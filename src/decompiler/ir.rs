use crate::core::types::{
    AnalysisResult, Architecture, BasicBlock, BinaryFormat, CallingConvention, CfgGraph, EdgeKind,
    FunctionInfo, InsnKind, Instruction, ProjectAnnotations,
};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiConv {
    Aapcs64,
    SysVAmd64,
    Win64,
    X86Cdecl,
    X86Stdcall,
    X86Fastcall,
    Aapcs32,
    Unknown,
}

impl AbiConv {
    pub fn display_name(self) -> &'static str {
        match self {
            AbiConv::Aapcs64 => "AAPCS64",
            AbiConv::SysVAmd64 => "SysV AMD64",
            AbiConv::Win64 => "Win64",
            AbiConv::X86Cdecl => "cdecl",
            AbiConv::X86Stdcall => "stdcall",
            AbiConv::X86Fastcall => "fastcall",
            AbiConv::Aapcs32 => "AAPCS32",
            AbiConv::Unknown => "unknown",
        }
    }

    /// C calling-convention qualifier emitted in signatures.
    /// NEVER emits `__fastcall` on AArch64, SysV AMD64, or ARM32.
    pub fn c_qualifier(self, format: BinaryFormat) -> &'static str {
        match self {
            AbiConv::Win64 => "__fastcall",
            AbiConv::X86Fastcall => "__fastcall",
            AbiConv::X86Stdcall => "__stdcall",
            AbiConv::X86Cdecl => match format {
                BinaryFormat::Pe32 => "__cdecl",
                _ => "",
            },
            AbiConv::Aapcs64 | AbiConv::SysVAmd64 | AbiConv::Aapcs32 | AbiConv::Unknown => "",
        }
    }

    pub fn param_regs(self) -> &'static [&'static str] {
        match self {
            AbiConv::Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            AbiConv::SysVAmd64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            AbiConv::Win64 => &["rcx", "rdx", "r8", "r9"],
            AbiConv::X86Fastcall => &["ecx", "edx"],
            AbiConv::X86Cdecl | AbiConv::X86Stdcall => &[],
            AbiConv::Aapcs32 => &["r0", "r1", "r2", "r3"],
            AbiConv::Unknown => &[],
        }
    }

    pub fn float_param_regs(self) -> &'static [&'static str] {
        match self {
            AbiConv::Aapcs64 => &["v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7"],
            AbiConv::SysVAmd64 => &[
                "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
            ],
            AbiConv::Win64 => &["xmm0", "xmm1", "xmm2", "xmm3"],
            AbiConv::Aapcs32 => &["s0", "s1", "s2", "s3"],
            _ => &[],
        }
    }

    pub fn ret_reg(self) -> &'static str {
        match self {
            AbiConv::Aapcs64 => "x0",
            AbiConv::SysVAmd64 | AbiConv::Win64 => "rax",
            AbiConv::X86Cdecl | AbiConv::X86Stdcall | AbiConv::X86Fastcall => "eax",
            AbiConv::Aapcs32 => "r0",
            AbiConv::Unknown => "rax",
        }
    }

    pub fn float_ret_reg(self) -> &'static str {
        match self {
            AbiConv::Aapcs64 => "v0",
            AbiConv::SysVAmd64 | AbiConv::Win64 => "xmm0",
            AbiConv::Aapcs32 => "s0",
            _ => "xmm0",
        }
    }

    pub fn is_callee_saved(self, canon: &str) -> bool {
        match self {
            AbiConv::Aapcs64 => {
                if let Some(num) = canon.strip_prefix('x') {
                    if let Ok(n) = num.parse::<u8>() {
                        return (19..=30).contains(&n);
                    }
                }
                if let Some(num) = canon.strip_prefix('v') {
                    if let Ok(n) = num.parse::<u8>() {
                        return (8..=15).contains(&n);
                    }
                }
                false
            }
            AbiConv::Win64 => matches!(
                canon,
                "rbx" | "rbp" | "rdi" | "rsi" | "r12" | "r13" | "r14" | "r15"
            ),
            AbiConv::SysVAmd64 => matches!(canon, "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15"),
            AbiConv::X86Cdecl | AbiConv::X86Stdcall | AbiConv::X86Fastcall => {
                matches!(canon, "ebx" | "ebp" | "esi" | "edi")
            }
            AbiConv::Aapcs32 => matches!(
                canon,
                "r4" | "r5" | "r6" | "r7" | "r8" | "r9" | "r10" | "r11" | "fp" | "sl" | "lr"
            ),
            AbiConv::Unknown => false,
        }
    }

    pub fn caller_saved_regs(self) -> &'static [&'static str] {
        match self {
            AbiConv::Aapcs64 => &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
                "x13", "x14", "x15", "x16", "x17", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
            ],
            AbiConv::Win64 => &[
                "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3",
                "xmm4", "xmm5",
            ],
            AbiConv::SysVAmd64 => &[
                "rax", "rdi", "rsi", "rdx", "rcx", "r8", "r9", "r10", "r11", "xmm0", "xmm1",
                "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
            ],
            AbiConv::X86Cdecl | AbiConv::X86Stdcall | AbiConv::X86Fastcall => {
                &["eax", "ecx", "edx", "xmm0", "xmm1", "xmm2", "xmm3"]
            }
            AbiConv::Aapcs32 => &["r0", "r1", "r2", "r3", "r12", "s0", "s1", "s2", "s3"],
            AbiConv::Unknown => &[],
        }
    }

    pub fn is_64bit(self) -> bool {
        matches!(self, AbiConv::Aapcs64 | AbiConv::SysVAmd64 | AbiConv::Win64)
    }

    pub fn word_type(self) -> &'static str {
        if self.is_64bit() {
            "__int64"
        } else {
            "int"
        }
    }
}

pub fn detect_abi(format: BinaryFormat, arch: &Architecture, blocks: &[BasicBlock]) -> AbiConv {
    match arch {
        Architecture::AArch64 => AbiConv::Aapcs64,
        Architecture::Arm32 => AbiConv::Aapcs32,
        Architecture::X86_64 => match format {
            BinaryFormat::Pe64 => AbiConv::Win64,
            _ => AbiConv::SysVAmd64,
        },
        Architecture::X86 => {
            // Inspect ret imm and early ecx/edx reads to distinguish stdcall/fastcall/cdecl
            let mut has_ret_imm = false;
            let mut reads_ecx_before_write = false;
            let mut wrote_ecx = false;
            for (bi, blk) in blocks.iter().enumerate() {
                for insn in &blk.insns {
                    let mn = insn.mnemonic.to_ascii_lowercase();
                    if (mn == "ret" || mn == "retn") && !insn.operands.trim().is_empty() {
                        if let Some(n) = parse_imm(&insn.operands) {
                            if n > 0 {
                                has_ret_imm = true;
                            }
                        }
                    }
                    if bi == 0 && !wrote_ecx {
                        let ops = split_operands(&insn.operands);
                        if ops.len() >= 2 {
                            let low_src = ops[1].to_ascii_lowercase();
                            if low_src == "ecx" || low_src == "cx" || low_src == "cl" {
                                if mn != "xor" || !ops[0].eq_ignore_ascii_case(&ops[1]) {
                                    reads_ecx_before_write = true;
                                }
                            }
                            let low_dst = ops[0].to_ascii_lowercase();
                            if (low_dst == "ecx" || low_dst == "cx" || low_dst == "cl")
                                && matches!(mn.as_str(), "mov" | "xor" | "lea" | "movzx" | "movsx")
                            {
                                wrote_ecx = true;
                            }
                        }
                    }
                }
            }
            if reads_ecx_before_write {
                AbiConv::X86Fastcall
            } else if has_ret_imm {
                AbiConv::X86Stdcall
            } else {
                AbiConv::X86Cdecl
            }
        }
        Architecture::Unknown(_) => AbiConv::Unknown,
    }
}

#[derive(Debug, Clone)]
pub enum CallTarget {
    Direct { va: u64, name: String },
    Indirect(Box<IrExpr>),
}

#[derive(Debug, Clone)]
pub enum IrExpr {
    Var(String),
    Imm(i64),
    UImm32(u32),
    UImm(u64),
    FloatImm(f64),
    StrLit {
        va: u64,
        value: String,
    },
    Symbol {
        va: u64,
        name: String,
    },
    Deref {
        ptr: Box<IrExpr>,
        size: u8,
        signed: bool,
    },
    Index {
        base: Box<IrExpr>,
        index: Box<IrExpr>,
        elem_size: u8,
        signed: bool,
    },
    FieldAccess {
        base: Box<IrExpr>,
        offset: i64,
        field_name: String,
        is_ptr: bool,
        size: u8,
    },
    AddrOf(Box<IrExpr>),
    Unary {
        op: &'static str,
        expr: Box<IrExpr>,
    },
    Binary {
        op: &'static str,
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
    },
    Cast {
        ty: String,
        expr: Box<IrExpr>,
    },
    Call {
        target: CallTarget,
        args: Vec<IrExpr>,
    },
    Ternary {
        cond: Box<IrExpr>,
        then_e: Box<IrExpr>,
        else_e: Box<IrExpr>,
    },
    /// Internal marker for high-multiply (`smulh` / `umulh`) so optimizer recovers exact magic division.
    HighMul {
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
        signed: bool,
        bits: u8,
    },
}

#[derive(Debug, Clone)]
pub enum IrStmt {
    Assign {
        va: u64,
        source_vas: Vec<u64>,
        dst: String,
        expr: IrExpr,
        comment: Option<String>,
    },
    Store {
        va: u64,
        source_vas: Vec<u64>,
        ptr: IrExpr,
        size: u8,
        value: IrExpr,
        comment: Option<String>,
    },
    StoreIndex {
        va: u64,
        source_vas: Vec<u64>,
        base: IrExpr,
        index: IrExpr,
        elem_size: u8,
        value: IrExpr,
        comment: Option<String>,
    },
    StoreField {
        va: u64,
        source_vas: Vec<u64>,
        base: IrExpr,
        offset: i64,
        field_name: String,
        is_ptr: bool,
        value: IrExpr,
        comment: Option<String>,
    },
    CallStmt {
        va: u64,
        source_vas: Vec<u64>,
        result: Option<String>,
        target: CallTarget,
        args: Vec<IrExpr>,
        comment: Option<String>,
    },
    Return {
        va: u64,
        source_vas: Vec<u64>,
        value: Option<IrExpr>,
        comment: Option<String>,
    },
    CondJump {
        va: u64,
        source_vas: Vec<u64>,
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

impl IrStmt {
    pub fn primary_va(&self) -> u64 {
        match self {
            IrStmt::Assign { va, .. }
            | IrStmt::Store { va, .. }
            | IrStmt::StoreIndex { va, .. }
            | IrStmt::StoreField { va, .. }
            | IrStmt::CallStmt { va, .. }
            | IrStmt::Return { va, .. }
            | IrStmt::CondJump { va, .. }
            | IrStmt::Jump { va, .. }
            | IrStmt::Comment { va, .. } => *va,
        }
    }

    pub fn all_vas(&self) -> Vec<u64> {
        match self {
            IrStmt::Assign { va, source_vas, .. }
            | IrStmt::Store { va, source_vas, .. }
            | IrStmt::StoreIndex { va, source_vas, .. }
            | IrStmt::StoreField { va, source_vas, .. }
            | IrStmt::CallStmt { va, source_vas, .. }
            | IrStmt::Return { va, source_vas, .. }
            | IrStmt::CondJump { va, source_vas, .. } => {
                if source_vas.is_empty() {
                    vec![*va]
                } else {
                    source_vas.clone()
                }
            }
            IrStmt::Jump { va, .. } | IrStmt::Comment { va, .. } => vec![*va],
        }
    }

    pub fn add_source_vas(&mut self, extra: &[u64]) {
        let target = match self {
            IrStmt::Assign { source_vas, .. }
            | IrStmt::Store { source_vas, .. }
            | IrStmt::StoreIndex { source_vas, .. }
            | IrStmt::StoreField { source_vas, .. }
            | IrStmt::CallStmt { source_vas, .. }
            | IrStmt::Return { source_vas, .. }
            | IrStmt::CondJump { source_vas, .. } => source_vas,
            _ => return,
        };
        for &v in extra {
            if target.len() >= 32 {
                break;
            }
            if !target.contains(&v) {
                target.push(v);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct LocalDecl {
    pub name: String,
    pub orig_name: String,
    pub ty: String,
    pub stack_offset: Option<i64>,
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
    pub branch_vas: Vec<u64>,
    pub true_target: Option<usize>,
    pub false_target: Option<usize>,
    pub uncond_target: Option<usize>,
    pub switch_expr: Option<IrExpr>,
    pub switch_cases: Vec<(i64, usize)>,
    pub switch_default: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct LiftedFunction {
    pub va: u64,
    pub name: String,
    pub format: BinaryFormat,
    pub abi: AbiConv,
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
    is_32bit: bool,
    vas: Vec<u64>,
}

#[derive(Debug, Clone)]
struct RegValue {
    expr: IrExpr,
    const_va: Option<u64>,
    adrp_page: Option<u64>,
    vas: Vec<u64>,
}

impl RegValue {
    fn simple(expr: IrExpr, va: u64) -> Self {
        Self {
            expr,
            const_va: None,
            adrp_page: None,
            vas: vec![va],
        }
    }
}

pub struct SymbolLookup {
    pub symbol_by_va: FxHashMap<u64, String>,
    pub func_by_va: FxHashMap<u64, String>,
}

impl SymbolLookup {
    pub fn build(analysis: &AnalysisResult, annotations: &ProjectAnnotations) -> Self {
        let mut symbol_by_va = FxHashMap::default();
        for (&va, name) in &analysis.symbol_by_va {
            if va != 0 && !name.is_empty() {
                symbol_by_va.entry(va).or_insert_with(|| name.clone());
            }
        }
        for sym in &analysis.image.symbols {
            if sym.va != 0 && !sym.name.is_empty() {
                let name = sym.demangled.clone().unwrap_or_else(|| sym.name.clone());
                symbol_by_va.entry(sym.va).or_insert(name);
            }
        }
        for stub in &analysis.image.plt_stubs {
            symbol_by_va
                .entry(stub.stub_va)
                .or_insert_with(|| stub.name.clone());
            symbol_by_va
                .entry(stub.got_va)
                .or_insert_with(|| stub.name.clone());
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

struct FrameSpills {
    skip_vas: FxHashSet<u64>,
    uses_fp: bool,
}

fn detect_frame_spills(
    arch: &Architecture,
    abi: AbiConv,
    blocks: &[BasicBlock],
    func_va: u64,
    func_end: u64,
) -> FrameSpills {
    let mut skip_vas = FxHashSet::default();
    let mut uses_fp = false;
    let mut spilled_regs: FxHashSet<String> = FxHashSet::default();
    let mut spill_slots: FxHashMap<(String, i64), String> = FxHashMap::default();
    let mut written_regs: FxHashSet<String> = FxHashSet::default();

    // 1. Entry block prologue scan (stop at first call, branch, condbranch, or return)
    if let Some(entry) = blocks.first() {
        for insn in &entry.insns {
            if matches!(
                insn.kind,
                InsnKind::Call | InsnKind::Branch | InsnKind::CondBranch | InsnKind::Return
            ) {
                break;
            }
            let mn = insn.mnemonic.to_ascii_lowercase();
            let ops = split_operands(&insn.operands);

            match arch {
                Architecture::AArch64 => {
                    if matches!(mn.as_str(), "pacibsp" | "paciasp" | "bti" | "hint") {
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    if (mn == "mov" || mn == "add")
                        && ops.len() >= 2
                        && ops[0].eq_ignore_ascii_case("x29")
                        && ops[1].eq_ignore_ascii_case("sp")
                    {
                        uses_fp = true;
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    if (mn == "sub" || mn == "add")
                        && ops
                            .first()
                            .is_some_and(|s| s.eq_ignore_ascii_case("sp"))
                    {
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    if mn == "stp" && ops.len() >= 3 {
                        if let Some(mem) = parse_a64_mem(&ops[2]) {
                            if mem.base == "sp" || mem.base == "x29" {
                                let r0 = ops[0].trim().to_ascii_lowercase();
                                let r1 = ops[1].trim().to_ascii_lowercase();
                                let is_fp_lr =
                                    (r0 == "x29" && r1 == "x30") || (r0 == "x30" && r1 == "x29");
                                let r0_full = is_a64_full_callee_saved(&r0);
                                let r1_full = is_a64_full_callee_saved(&r1);
                                let c0 = canon_reg_for_arch(arch, &r0).0;
                                let c1 = canon_reg_for_arch(arch, &r1).0;
                                if is_fp_lr
                                    || (r0_full
                                        && r1_full
                                        && !written_regs.contains(&c0)
                                        && !written_regs.contains(&c1))
                                {
                                    skip_vas.insert(insn.va);
                                    spilled_regs.insert(c0.clone());
                                    spilled_regs.insert(c1.clone());
                                    spill_slots.insert((mem.base.clone(), mem.disp), c0);
                                    spill_slots.insert((mem.base.clone(), mem.disp + 8), c1);
                                    continue;
                                }
                            }
                        }
                    }
                    if (mn == "str" || mn == "stur") && ops.len() >= 2 {
                        if let Some(mem) = parse_a64_mem(&ops[1]) {
                            if mem.base == "sp" || mem.base == "x29" {
                                let r0 = ops[0].trim().to_ascii_lowercase();
                                let c0 = canon_reg_for_arch(arch, &r0).0;
                                if is_a64_full_callee_saved(&r0) && !written_regs.contains(&c0) {
                                    skip_vas.insert(insn.va);
                                    spilled_regs.insert(c0.clone());
                                    spill_slots.insert((mem.base, mem.disp), c0);
                                    continue;
                                }
                            }
                        }
                    }
                    // Track written registers so later stores of modified callee-saved regs are NEVER skipped!
                    if !ops.is_empty()
                        && !matches!(
                            mn.as_str(),
                            "str" | "stur" | "strb" | "strh" | "stp" | "cmp" | "cmn" | "tst"
                        )
                    {
                        let c = canon_reg_for_arch(arch, &ops[0]).0;
                        if !c.is_empty() {
                            written_regs.insert(c);
                        }
                    }
                }
                Architecture::X86_64 | Architecture::X86 => {
                    if matches!(mn.as_str(), "endbr64" | "endbr32") {
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    if mn == "push" && !ops.is_empty() {
                        let c = canon_reg_for_arch(arch, &ops[0]).0;
                        if abi.is_callee_saved(&c) && !written_regs.contains(&c) {
                            skip_vas.insert(insn.va);
                            spilled_regs.insert(c);
                            continue;
                        }
                    }
                    if mn == "mov"
                        && ops.len() == 2
                        && ((ops[0].eq_ignore_ascii_case("rbp")
                            && ops[1].eq_ignore_ascii_case("rsp"))
                            || (ops[0].eq_ignore_ascii_case("ebp")
                                && ops[1].eq_ignore_ascii_case("esp")))
                    {
                        uses_fp = true;
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    if (mn == "sub" || mn == "and")
                        && ops
                            .first()
                            .is_some_and(|s| s.eq_ignore_ascii_case("rsp") || s.eq_ignore_ascii_case("esp"))
                    {
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    // Win64 home-space / stack callee-saved spill: mov [rsp+off], rbx/rsi/rdi
                    if mn == "mov" && ops.len() == 2 && ops[0].contains('[') {
                        if let Some(sib) = parse_x86_sib(&ops[0]) {
                            let is_sp_base = matches!(
                                sib.base.as_deref(),
                                Some("rsp" | "rbp" | "esp" | "ebp")
                            );
                            if is_sp_base && sib.index.is_none() {
                                let (c, is32) = canon_reg_for_arch(arch, &ops[1]);
                                let full_width = if abi.is_64bit() { !is32 } else { true };
                                if full_width
                                    && abi.is_callee_saved(&c)
                                    && !written_regs.contains(&c)
                                {
                                    skip_vas.insert(insn.va);
                                    spilled_regs.insert(c.clone());
                                    if let Some(b) = sib.base {
                                        spill_slots.insert((b, sib.disp), c);
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                    if !ops.is_empty()
                        && !ops[0].contains('[')
                        && !matches!(mn.as_str(), "cmp" | "test" | "push")
                    {
                        let c = canon_reg_for_arch(arch, &ops[0]).0;
                        written_regs.insert(c);
                    }
                }
                Architecture::Arm32 => {
                    if (mn == "push" || mn.starts_with("stm")) && insn.operands.contains('{') {
                        skip_vas.insert(insn.va);
                        for r in extract_arm32_reglist(&insn.operands) {
                            let c = canon_reg_for_arch(arch, &r).0;
                            if abi.is_callee_saved(&c) {
                                spilled_regs.insert(c);
                            }
                        }
                        continue;
                    }
                    if (mn == "add" || mn == "mov")
                        && ops.len() >= 2
                        && (ops[0].eq_ignore_ascii_case("fp")
                            || ops[0].eq_ignore_ascii_case("r11")
                            || ops[0].eq_ignore_ascii_case("r7"))
                        && ops[1].eq_ignore_ascii_case("sp")
                    {
                        uses_fp = true;
                        skip_vas.insert(insn.va);
                        continue;
                    }
                    if mn == "sub" && ops.first().is_some_and(|s| s.eq_ignore_ascii_case("sp")) {
                        skip_vas.insert(insn.va);
                        continue;
                    }
                }
                Architecture::Unknown(_) => {}
            }
        }
    }

    // 2. Epilogue scan in every block that ends in Return or tail-call
    for blk in blocks {
        let is_exit_blk = blk.insns.last().is_some_and(|last| {
            last.kind == InsnKind::Return
                || (last.kind == InsnKind::Branch
                    && last
                        .branch_target
                        .is_some_and(|t| t < func_va || t >= func_end))
        });
        if !is_exit_blk {
            continue;
        }
        // Walk backwards over the trailing epilogue sequence (up to 16 insns before ret/tail-call)
        let end_idx = blk.insns.len().saturating_sub(1);
        let start_idx = end_idx.saturating_sub(16);
        for insn in blk.insns[start_idx..end_idx].iter().rev() {
            let mn = insn.mnemonic.to_ascii_lowercase();
            let ops = split_operands(&insn.operands);
            let mut is_epilogue_op = false;
            match arch {
                Architecture::AArch64 => {
                    if matches!(mn.as_str(), "autibsp" | "autiasp" | "hint") {
                        is_epilogue_op = true;
                    } else if (mn == "add" || mn == "mov")
                        && ops.first().is_some_and(|s| s.eq_ignore_ascii_case("sp"))
                    {
                        is_epilogue_op = true;
                    } else if mn == "ldp" && ops.len() >= 3 {
                        if let Some(mem) = parse_a64_mem(&ops[2]) {
                            if mem.base == "sp" || mem.base == "x29" {
                                let r0 = ops[0].trim().to_ascii_lowercase();
                                let r1 = ops[1].trim().to_ascii_lowercase();
                                let c0 = canon_reg_for_arch(arch, &r0).0;
                                let c1 = canon_reg_for_arch(arch, &r1).0;
                                if (r0 == "x29" && r1 == "x30")
                                    || (is_a64_full_callee_saved(&r0)
                                        && is_a64_full_callee_saved(&r1)
                                        && (spilled_regs.contains(&c0)
                                            || spilled_regs.contains(&c1)))
                                {
                                    is_epilogue_op = true;
                                }
                            }
                        }
                    } else if (mn == "ldr" || mn == "ldur") && ops.len() >= 2 {
                        if let Some(mem) = parse_a64_mem(&ops[1]) {
                            if mem.base == "sp" || mem.base == "x29" {
                                let r0 = ops[0].trim().to_ascii_lowercase();
                                let c0 = canon_reg_for_arch(arch, &r0).0;
                                if is_a64_full_callee_saved(&r0)
                                    && (spilled_regs.contains(&c0)
                                        || spill_slots.get(&(mem.base, mem.disp)) == Some(&c0))
                                {
                                    is_epilogue_op = true;
                                }
                            }
                        }
                    }
                }
                Architecture::X86_64 | Architecture::X86 => {
                    if mn == "leave" {
                        is_epilogue_op = true;
                    } else if (mn == "add" || mn == "mov")
                        && ops
                            .first()
                            .is_some_and(|s| s.eq_ignore_ascii_case("rsp") || s.eq_ignore_ascii_case("esp"))
                    {
                        is_epilogue_op = true;
                    } else if mn == "pop" && !ops.is_empty() {
                        let c = canon_reg_for_arch(arch, &ops[0]).0;
                        if abi.is_callee_saved(&c) {
                            is_epilogue_op = true;
                        }
                    } else if mn == "mov" && ops.len() == 2 && ops[1].contains('[') {
                        if let Some(sib) = parse_x86_sib(&ops[1]) {
                            if let Some(b) = sib.base {
                                let (c, is32) = canon_reg_for_arch(arch, &ops[0]);
                                let full = if abi.is_64bit() { !is32 } else { true };
                                if full
                                    && abi.is_callee_saved(&c)
                                    && (spill_slots.get(&(b, sib.disp)) == Some(&c)
                                        || spilled_regs.contains(&c))
                                {
                                    is_epilogue_op = true;
                                }
                            }
                        }
                    }
                }
                Architecture::Arm32 => {
                    if (mn == "pop" || mn.starts_with("ldm"))
                        && insn.operands.contains('{')
                        && !insn.operands.to_ascii_lowercase().contains("pc")
                    {
                        is_epilogue_op = true;
                    } else if (mn == "add" || mn == "mov")
                        && ops.first().is_some_and(|s| s.eq_ignore_ascii_case("sp"))
                    {
                        is_epilogue_op = true;
                    }
                }
                Architecture::Unknown(_) => {}
            }
            if is_epilogue_op {
                skip_vas.insert(insn.va);
            }
        }
    }

    FrameSpills { skip_vas, uses_fp }
}

fn is_a64_full_callee_saved(reg: &str) -> bool {
    let r = reg.trim().to_ascii_lowercase();
    if let Some(num) = r.strip_prefix('x') {
        if let Ok(n) = num.parse::<u8>() {
            return (19..=30).contains(&n);
        }
    }
    if let Some(num) = r.strip_prefix('d').or_else(|| r.strip_prefix('q')) {
        if let Ok(n) = num.parse::<u8>() {
            return (8..=15).contains(&n);
        }
    }
    false
}

fn canon_reg_for_arch(arch: &Architecture, reg: &str) -> (String, bool) {
    let r = reg.trim().to_ascii_lowercase();
    match arch {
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
            if let Some(rest) = r
                .strip_prefix('d')
                .or_else(|| r.strip_prefix('s'))
                .or_else(|| r.strip_prefix('q'))
                .or_else(|| r.strip_prefix('h'))
            {
                if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                    return (format!("v{rest}"), r.starts_with('s'));
                }
            }
            if r == "fp" {
                return ("x29".to_string(), false);
            }
            if r == "lr" {
                return ("x30".to_string(), false);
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
                _ if r.starts_with('r')
                    && (r.ends_with('d') || r.ends_with('w') || r.ends_with('b')) =>
                {
                    let base = &r[..r.len() - 1];
                    if base.len() >= 2 && base[1..].chars().all(|c| c.is_ascii_digit()) {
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
        Architecture::Arm32 => {
            let c = match r.as_str() {
                "fp" => "r11",
                "ip" => "r12",
                "sl" => "r10",
                "sb" => "r9",
                "r13" => "sp",
                "r14" => "lr",
                "r15" => "pc",
                _ => r.as_str(),
            };
            (c.to_string(), true)
        }
        Architecture::Unknown(_) => (r, false),
    }
}

struct LiftCtx<'a> {
    analysis: &'a AnalysisResult,
    annotations: &'a ProjectAnnotations,
    arch: &'a Architecture,
    abi: AbiConv,
    func_va: u64,
    func_end: u64,
    spills: FrameSpills,
    reg_to_var: FxHashMap<String, String>,
    stack_to_var: FxHashMap<i64, String>,
    locals: Vec<LocalDecl>,
    local_set: FxHashSet<String>,
    next_var_idx: usize,
    param_regs_used: Vec<(usize, String, String)>, // (1-based idx, name, type)
    writes_ret_reg: bool,
    ret_is_32bit: bool,
    ret_is_float: bool,
    warnings: Vec<String>,
    lookup: &'a SymbolLookup,
}

impl<'a> LiftCtx<'a> {
    fn new(
        analysis: &'a AnalysisResult,
        annotations: &'a ProjectAnnotations,
        arch: &'a Architecture,
        abi: AbiConv,
        func_va: u64,
        func_end: u64,
        spills: FrameSpills,
        lookup: &'a SymbolLookup,
    ) -> Self {
        Self {
            analysis,
            annotations,
            arch,
            abi,
            func_va,
            func_end,
            spills,
            reg_to_var: FxHashMap::default(),
            stack_to_var: FxHashMap::default(),
            locals: Vec::new(),
            local_set: FxHashSet::default(),
            next_var_idx: 1,
            param_regs_used: Vec::new(),
            writes_ret_reg: false,
            ret_is_32bit: false,
            ret_is_float: false,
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
            orig_name: name.clone(),
            ty: ty.to_string(),
            stack_offset: None,
            comment,
        });
        name
    }

    fn canon_reg(&self, reg: &str) -> (String, bool) {
        canon_reg_for_arch(self.arch, reg)
    }

    fn is_frame_or_sp(&self, canon: &str) -> bool {
        match self.arch {
            Architecture::AArch64 => canon == "sp" || (self.spills.uses_fp && canon == "x29"),
            Architecture::X86_64 => canon == "rsp" || (self.spills.uses_fp && canon == "rbp"),
            Architecture::X86 => canon == "esp" || (self.spills.uses_fp && canon == "ebp"),
            Architecture::Arm32 => canon == "sp" || (self.spills.uses_fp && canon == "r11"),
            Architecture::Unknown(_) => false,
        }
    }

    fn param_index_for_reg(&self, canon: &str) -> Option<(usize, bool)> {
        // Only integer/GP ABI parameter registers map to positional `a1..aN`.
        // SIMD/FP regs (`v0..v7`, `xmm0..xmm7`) must NOT collide with GP `a1..aN`
        // (e.g., AArch64 NEON `q0`/`d0` copy instructions in functions taking pointer `x0`).
        for (i, &r) in self.abi.param_regs().iter().enumerate() {
            if canon == r {
                return Some((i + 1, false));
            }
        }
        None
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

    fn resolve_got_or_rodata_load(&self, va: u64, size: u8, signed: bool) -> IrExpr {
        // Direct symbol (e.g. GOT/IAT import entry or named global)
        if let Some(name) = self.lookup.symbol_by_va.get(&va) {
            return IrExpr::Symbol {
                va,
                name: name.clone(),
            };
        }
        if let Some(name) = self.lookup.func_by_va.get(&va) {
            return IrExpr::Symbol {
                va,
                name: name.clone(),
            };
        }
        // Check if VA points into a read-only section containing a pointer to a string or symbol
        if size == 8 || (size == 4 && !self.abi.is_64bit()) {
            if let Some(sec) = self.analysis.image.section_at_va(va) {
                if !sec.writable {
                    let target = if size == 8 {
                        self.analysis.image.read_u64_le(va)
                    } else {
                        self.analysis.image.read_u32_le(va).map(u64::from)
                    };
                    if let Some(ptr_val) = target {
                        if ptr_val != 0 {
                            if let Some(&idx) = self.analysis.string_by_va.get(&ptr_val) {
                                if let Some(s) = self.analysis.strings.get(idx) {
                                    return IrExpr::StrLit {
                                        va: ptr_val,
                                        value: s.value.clone(),
                                    };
                                }
                            }
                            if let Some(name) = self
                                .lookup
                                .symbol_by_va
                                .get(&ptr_val)
                                .or_else(|| self.lookup.func_by_va.get(&ptr_val))
                            {
                                return IrExpr::Symbol {
                                    va: ptr_val,
                                    name: name.clone(),
                                };
                            }
                        }
                    }
                }
            }
        }
        let sym = self.resolve_va_expr(va);
        match sym {
            IrExpr::StrLit { .. } => sym,
            _ => IrExpr::Deref {
                ptr: Box::new(IrExpr::AddrOf(Box::new(sym))),
                size,
                signed,
            },
        }
    }

    fn resolve_call_target(
        &mut self,
        insn: &Instruction,
        reg_vals: &FxHashMap<String, RegValue>,
    ) -> CallTarget {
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
            if let Some(name) = self
                .lookup
                .symbol_by_va
                .get(&t)
                .or_else(|| self.lookup.func_by_va.get(&t))
            {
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
            if let Some(mem) = parse_a64_mem(op) {
                let ptr = build_a64_ptr_expr(self, &mem, reg_vals);
                return CallTarget::Indirect(Box::new(IrExpr::Deref {
                    ptr: Box::new(ptr),
                    size: if self.abi.is_64bit() { 8 } else { 4 },
                    signed: false,
                }));
            }
        }
        let (canon, _) = self.canon_reg(op);
        if let Some(rv) = reg_vals.get(&canon) {
            if let Some(va) = rv.const_va {
                if let Some(name) = self
                    .lookup
                    .symbol_by_va
                    .get(&va)
                    .or_else(|| self.lookup.func_by_va.get(&va))
                {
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
        if self.is_frame_or_sp(&canon) {
            let sname = self.var_for_stack(0, if self.abi.is_64bit() { 8 } else { 4 });
            return IrExpr::AddrOf(Box::new(IrExpr::Var(sname)));
        }
        if let Some(var) = self.reg_to_var.get(&canon) {
            return IrExpr::Var(var.clone());
        }
        if let Some((p_idx, is_float)) = self.param_index_for_reg(&canon) {
            let pname = format!("a{p_idx}");
            let pty = if is_float {
                if is32 { "float" } else { "double" }
            } else if is32 || !self.abi.is_64bit() {
                "int"
            } else {
                "__int64"
            };
            if !self.param_regs_used.iter().any(|(idx, _, _)| *idx == p_idx) {
                self.param_regs_used
                    .push((p_idx, pname.clone(), pty.to_string()));
            }
            return IrExpr::Var(pname);
        }
        let ty = if is32 || !self.abi.is_64bit() {
            "int"
        } else {
            "__int64"
        };
        let v = self.alloc_local(ty, Some(canon.clone()));
        self.reg_to_var.insert(canon, v.clone());
        IrExpr::Var(v)
    }

    fn var_for_reg_write(&mut self, reg: &str) -> String {
        let (canon, is32) = self.canon_reg(reg);
        if canon == self.abi.ret_reg() {
            self.writes_ret_reg = true;
            self.ret_is_32bit = is32 || !self.abi.is_64bit();
            self.ret_is_float = false;
        } else if canon == self.abi.float_ret_reg() {
            self.writes_ret_reg = true;
            self.ret_is_32bit = is32;
            self.ret_is_float = true;
        }
        if let Some(var) = self.reg_to_var.get(&canon) {
            return var.clone();
        }
        let ty = if is32 || !self.abi.is_64bit() {
            "int"
        } else {
            "__int64"
        };
        let v = self.alloc_local(ty, Some(canon.clone()));
        self.reg_to_var.insert(canon, v.clone());
        v
    }

    fn var_for_stack_param(&mut self, param_idx: usize) -> String {
        let pname = format!("a{param_idx}");
        let pty = self.abi.word_type().to_string();
        if !self
            .param_regs_used
            .iter()
            .any(|(idx, _, _)| *idx == param_idx)
        {
            self.param_regs_used.push((param_idx, pname.clone(), pty));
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
            _ => self.abi.word_type(),
        };
        let (name, comment) = if offset < 0 {
            let abs = offset.unsigned_abs();
            (format!("var_{:X}", abs), format!("[sp-0x{:X}]", abs))
        } else if offset == 0 {
            ("var_0".to_string(), "[sp+0x0]".to_string())
        } else {
            (format!("var_s{:X}", offset as u64), format!("[sp+0x{:X}]", offset as u64))
        };
        let final_name = if self.local_set.contains(&name) {
            self.alloc_local(ty, Some(comment))
        } else {
            self.local_set.insert(name.clone());
            self.locals.push(LocalDecl {
                name: name.clone(),
                orig_name: name.clone(),
                ty: ty.to_string(),
                stack_offset: Some(offset),
                comment: Some(comment),
            });
            name
        };
        self.stack_to_var.insert(offset, final_name.clone());
        final_name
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

    let cfg: Option<&CfgGraph> = analysis.cfgs.get(&func_va);
    let insns_fallback = analysis.disasm_by_func.get(&func_va);

    let mut warnings = Vec::new();
    let raw_blocks: Vec<BasicBlock> = if let Some(g) = cfg {
        g.blocks.clone()
    } else if let Some(insns) = insns_fallback {
        let end_va = insns
            .last()
            .map(|i| i.va + i.bytes.len() as u64)
            .unwrap_or(func_va);
        vec![BasicBlock {
            id: 0,
            start_va: func_va,
            end_va,
            insns: insns.clone(),
            succs: Vec::new(),
            preds: Vec::new(),
        }]
    } else {
        warnings.push("No disassembled instructions available for function".to_string());
        Vec::new()
    };

    let func_end = func_info
        .map(|f| f.end_va)
        .or_else(|| raw_blocks.iter().map(|b| b.end_va).max())
        .unwrap_or(func_va);

    let abi = func_info
        .map(|f| match f.calling_convention {
            CallingConvention::Aapcs64 => AbiConv::Aapcs64,
            CallingConvention::Aapcs32 => AbiConv::Aapcs32,
            CallingConvention::SysVAmd64 => AbiConv::SysVAmd64,
            CallingConvention::Win64 => AbiConv::Win64,
            CallingConvention::Cdecl => AbiConv::X86Cdecl,
            CallingConvention::Stdcall => AbiConv::X86Stdcall,
            CallingConvention::Fastcall | CallingConvention::Thiscall => AbiConv::X86Fastcall,
            CallingConvention::Unknown => {
                detect_abi(analysis.image.format, &analysis.image.arch, &raw_blocks)
            }
        })
        .unwrap_or_else(|| detect_abi(analysis.image.format, &analysis.image.arch, &raw_blocks));
    let spills = detect_frame_spills(&analysis.image.arch, abi, &raw_blocks, func_va, func_end);

    let mut ctx = LiftCtx::new(
        analysis,
        annotations,
        &analysis.image.arch,
        abi,
        func_va,
        func_end,
        spills,
        lookup,
    );
    ctx.warnings.extend(warnings);

    let mut va_to_block = FxHashMap::default();
    for (idx, b) in raw_blocks.iter().enumerate() {
        va_to_block.insert(b.start_va, idx);
    }

    // Track per-block exit ADRP pages for clean single-predecessor propagation
    let mut exit_adrp_pages: Vec<FxHashMap<String, (u64, u64)>> =
        vec![FxHashMap::default(); raw_blocks.len()];
    let mut lifted_blocks = Vec::with_capacity(raw_blocks.len());
    let mut is_noreturn = false;

    for blk in &raw_blocks {
        let seed_adrp = if blk.preds.len() == 1 {
            let p = blk.preds[0];
            if p < blk.id {
                Some(&exit_adrp_pages[p])
            } else {
                None
            }
        } else {
            None
        };

        let (mut lb, out_adrp) = lift_block(&mut ctx, blk, &va_to_block, func_info, seed_adrp);
        if blk.id < exit_adrp_pages.len() {
            exit_adrp_pages[blk.id] = out_adrp;
        }

        if let Some(last) = lb.stmts.last() {
            if matches!(
                last,
                IrStmt::CallStmt { target: CallTarget::Direct { name, .. }, .. }
                if is_noreturn_name(name)
            ) {
                is_noreturn = true;
            }
        }

        let mut switch_cases = Vec::new();
        for edge in &blk.succs {
            lb.succs.push((edge.to_block, edge.kind));
            match edge.kind {
                EdgeKind::TrueBranch => lb.true_target = Some(edge.to_block),
                EdgeKind::FalseBranch | EdgeKind::Fallthrough => {
                    if lb.branch_cond.is_some() {
                        lb.false_target = Some(edge.to_block);
                    } else if lb.uncond_target.is_none() {
                        lb.uncond_target = Some(edge.to_block);
                    }
                }
                EdgeKind::Unconditional => lb.uncond_target = Some(edge.to_block),
                EdgeKind::SwitchCase => {
                    switch_cases.push((switch_cases.len() as i64, edge.to_block));
                }
                EdgeKind::Indirect => {
                    if blk.succs.len() > 2 {
                        switch_cases.push((switch_cases.len() as i64, edge.to_block));
                    }
                }
            }
        }
        if !switch_cases.is_empty() {
            lb.switch_cases = switch_cases;
            if lb.switch_expr.is_none() {
                lb.switch_expr = Some(IrExpr::Var("switch_idx".to_string()));
            }
        }
        // Attach analyzer-recovered switch tables for this block if available
        if let Some(tables) = analysis.switch_tables.get(&func_va) {
            for tbl in tables {
                if tbl.branch_va >= blk.start_va && tbl.branch_va < blk.end_va {
                    let mut cases = Vec::new();
                    for &(case_val, target_va) in &tbl.targets {
                        if let Some(&b_idx) = va_to_block.get(&target_va) {
                            cases.push((case_val, b_idx));
                        }
                    }
                    if !cases.is_empty() {
                        lb.switch_cases = cases;
                        lb.switch_default = tbl
                            .default_target
                            .and_then(|d| va_to_block.get(&d).copied());
                        if let Some(ref reg) = tbl.index_reg {
                            let (canon, _) = ctx.canon_reg(reg);
                            if let Some(var) = ctx.reg_to_var.get(&canon) {
                                lb.switch_expr = Some(IrExpr::Var(var.clone()));
                            } else if let Some((p_idx, _)) = ctx.param_index_for_reg(&canon) {
                                lb.switch_expr = Some(IrExpr::Var(format!("a{p_idx}")));
                            }
                        }
                        if !lb.branch_vas.contains(&tbl.branch_va) {
                            lb.branch_vas.push(tbl.branch_va);
                        }
                    }
                }
            }
        }
        lb.preds = blk.preds.clone();
        lifted_blocks.push(lb);
    }

    ctx.param_regs_used.sort_by_key(|(idx, _, _)| *idx);
    let params: Vec<(String, String)> = ctx
        .param_regs_used
        .iter()
        .map(|(_, pname, pty)| (pty.clone(), pname.clone()))
        .collect();

    let return_type = if is_noreturn && !ctx.writes_ret_reg {
        "void".to_string()
    } else if !ctx.writes_ret_reg {
        "void".to_string()
    } else if ctx.ret_is_float {
        if ctx.ret_is_32bit { "float" } else { "double" }.to_string()
    } else if ctx.ret_is_32bit || !abi.is_64bit() {
        "int".to_string()
    } else {
        "__int64".to_string()
    };

    LiftedFunction {
        va: func_va,
        name,
        format: analysis.image.format,
        abi,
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
        "abort"
            | "__stack_chk_fail"
            | "_exit"
            | "exit"
            | "__assert2"
            | "__assert_fail"
            | "ExitProcess"
            | "FatalExit"
            | "__cxa_throw"
            | "_Unwind_Resume"
    )
}

fn lift_block(
    ctx: &mut LiftCtx<'_>,
    blk: &BasicBlock,
    _va_to_block: &FxHashMap<u64, usize>,
    _func_info: Option<&FunctionInfo>,
    seed_adrp: Option<&FxHashMap<String, (u64, u64)>>,
) -> (LiftedBlock, FxHashMap<String, (u64, u64)>) {
    let mut stmts = Vec::with_capacity(blk.insns.len());
    let mut reg_vals: FxHashMap<String, RegValue> = FxHashMap::default();
    if let Some(seed) = seed_adrp {
        for (reg, &(page, va)) in seed {
            reg_vals.insert(
                reg.clone(),
                RegValue {
                    expr: IrExpr::UImm(page),
                    const_va: Some(page),
                    adrp_page: Some(page),
                    vas: vec![va],
                },
            );
        }
    }
    let mut last_flags: Option<FlagState> = None;
    let mut branch_cond: Option<IrExpr> = None;
    let mut branch_vas: Vec<u64> = Vec::new();
    let mut switch_expr: Option<IrExpr> = None;
    let mut x86_pushed_args: Vec<IrExpr> = Vec::new();
    let mut last_const_stmt: FxHashMap<String, usize> = FxHashMap::default();

    for insn in &blk.insns {
        if ctx.spills.skip_vas.contains(&insn.va) {
            if let Some(c) = ctx.annotations.comments.get(&insn.va) {
                stmts.push(IrStmt::Comment {
                    va: insn.va,
                    text: c.clone(),
                });
            }
            continue;
        }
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
                    &mut branch_vas,
                    &mut switch_expr,
                    &mut last_const_stmt,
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
                    &mut branch_vas,
                    &mut switch_expr,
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
                    &mut branch_vas,
                    &mut last_const_stmt,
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

    let mut out_adrp = FxHashMap::default();
    for (k, v) in &reg_vals {
        if let Some(page) = v.adrp_page {
            let va = v.vas.first().copied().unwrap_or(blk.start_va);
            out_adrp.insert(k.clone(), (page, va));
        }
    }

    (
        LiftedBlock {
            id: blk.id,
            start_va: blk.start_va,
            end_va: blk.end_va,
            stmts,
            succs: Vec::new(),
            preds: Vec::new(),
            branch_cond,
            branch_vas,
            true_target: None,
            false_target: None,
            uncond_target: None,
            switch_expr,
            switch_cases: Vec::new(),
            switch_default: None,
        },
        out_adrp,
    )
}

pub fn parse_imm(s: &str) -> Option<i64> {
    let t = s
        .trim()
        .trim_start_matches('#')
        .trim_end_matches('h')
        .trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok().map(|v| v as i64)
    } else if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        u64::from_str_radix(hex, 16)
            .ok()
            .map(|v| -(v as i64))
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
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth = (depth - 1).max(0),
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

struct A64Mem {
    base: String,
    index: Option<String>,
    shift: u8,
    disp: i64,
}

fn parse_a64_mem(op: &str) -> Option<A64Mem> {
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
        return Some(A64Mem {
            base,
            index: None,
            shift: 0,
            disp: 0,
        });
    }
    if let Some(imm) = parse_imm(&parts[1]) {
        return Some(A64Mem {
            base,
            index: None,
            shift: 0,
            disp: imm,
        });
    }
    let idx = parts[1].trim().to_ascii_lowercase();
    let shift = parts
        .get(2)
        .and_then(|s| parse_shift_amount(s))
        .unwrap_or(0);
    Some(A64Mem {
        base,
        index: Some(idx),
        shift,
        disp: 0,
    })
}

fn parse_shift_amount(spec: &str) -> Option<u8> {
    let low = spec.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = low.split_whitespace().collect();
    if tokens.len() >= 2 {
        return parse_imm(tokens[1]).map(|v| (v & 63) as u8);
    }
    None
}

fn apply_a64_shift(expr: IrExpr, spec: Option<&String>) -> IrExpr {
    let Some(s) = spec else {
        return expr;
    };
    let low = s.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = low.split_whitespace().collect();
    if tokens.is_empty() {
        return expr;
    }
    let kind = tokens[0];
    let amt = tokens.get(1).and_then(|t| parse_imm(t)).unwrap_or(0);
    let extended = match kind {
        "sxtw" => IrExpr::Cast {
            ty: "__int64".to_string(),
            expr: Box::new(IrExpr::Cast {
                ty: "int".to_string(),
                expr: Box::new(expr),
            }),
        },
        "uxtw" => IrExpr::Cast {
            ty: "unsigned int".to_string(),
            expr: Box::new(expr),
        },
        "sxth" => IrExpr::Cast {
            ty: "short".to_string(),
            expr: Box::new(expr),
        },
        "uxth" => IrExpr::Cast {
            ty: "unsigned short".to_string(),
            expr: Box::new(expr),
        },
        "sxtb" => IrExpr::Cast {
            ty: "signed char".to_string(),
            expr: Box::new(expr),
        },
        "uxtb" => IrExpr::Cast {
            ty: "unsigned char".to_string(),
            expr: Box::new(expr),
        },
        _ => expr,
    };
    if amt == 0 {
        return extended;
    }
    let op = match kind {
        "lsr" | "asr" => ">>",
        _ => "<<",
    };
    IrExpr::Binary {
        op,
        lhs: Box::new(extended),
        rhs: Box::new(IrExpr::Imm(amt)),
    }
}

fn build_a64_ptr_expr(
    ctx: &mut LiftCtx<'_>,
    mem: &A64Mem,
    reg_vals: &FxHashMap<String, RegValue>,
) -> IrExpr {
    let mut ptr = ctx.var_for_reg_read(&mem.base, reg_vals);
    if let Some(idx) = &mem.index {
        let mut idx_e = ctx.var_for_reg_read(idx, reg_vals);
        if mem.shift > 0 {
            idx_e = IrExpr::Binary {
                op: "*",
                lhs: Box::new(idx_e),
                rhs: Box::new(IrExpr::Imm(1i64 << mem.shift)),
            };
        }
        ptr = IrExpr::Binary {
            op: "+",
            lhs: Box::new(ptr),
            rhs: Box::new(idx_e),
        };
    }
    if mem.disp != 0 {
        let op = if mem.disp > 0 { "+" } else { "-" };
        ptr = IrExpr::Binary {
            op,
            lhs: Box::new(ptr),
            rhs: Box::new(IrExpr::Imm(mem.disp.abs())),
        };
    }
    ptr
}

fn collect_call_args(
    ctx: &mut LiftCtx<'_>,
    reg_vals: &FxHashMap<String, RegValue>,
    max_args: usize,
) -> Vec<IrExpr> {
    let arg_regs = ctx.abi.param_regs();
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

fn clear_caller_saved(abi: AbiConv, reg_vals: &mut FxHashMap<String, RegValue>) {
    for r in abi.caller_saved_regs() {
        reg_vals.remove(*r);
    }
}

fn cond_from_flags(cc: &str, flags: &Option<FlagState>) -> (IrExpr, Vec<u64>) {
    let Some(f) = flags else {
        return (IrExpr::Var(format!("cond_{cc}")), Vec::new());
    };
    let vas = f.vas.clone();
    if f.is_test {
        let is_same = match (&f.lhs, &f.rhs) {
            (IrExpr::Var(a), IrExpr::Var(b)) => a == b,
            _ => false,
        };
        let test_expr = if is_same {
            f.lhs.clone()
        } else {
            IrExpr::Binary {
                op: "&",
                lhs: Box::new(f.lhs.clone()),
                rhs: Box::new(f.rhs.clone()),
            }
        };
        let op = match cc {
            "eq" | "e" | "z" => "==",
            "ne" | "nz" => "!=",
            "mi" | "s" | "l" | "lt" => "<",
            "pl" | "ns" | "ge" => ">=",
            "le" | "ng" => "<=",
            "g" | "gt" => ">",
            _ => "!=",
        };
        return (
            IrExpr::Binary {
                op,
                lhs: Box::new(test_expr),
                rhs: Box::new(IrExpr::Imm(0)),
            },
            vas,
        );
    }

    let is_unsigned = matches!(
        cc,
        "lo" | "b" | "c" | "cc" | "nae" | "ls" | "be" | "na" | "hi" | "a" | "nbe" | "hs" | "ae"
            | "nb" | "nc" | "cs"
    );
    let op = match cc {
        "eq" | "e" | "z" => "==",
        "ne" | "nz" => "!=",
        "lt" | "l" | "nge" | "lo" | "b" | "c" | "cc" | "nae" | "mi" | "s" => "<",
        "le" | "ng" | "ls" | "be" | "na" => "<=",
        "gt" | "g" | "nle" | "hi" | "a" | "nbe" => ">",
        "ge" | "nl" | "hs" | "ae" | "nb" | "nc" | "cs" | "pl" | "ns" => ">=",
        _ => "!=",
    };

    let (lhs, rhs) = if is_unsigned && !matches!(f.rhs, IrExpr::Imm(0) | IrExpr::UImm(0) | IrExpr::UImm32(0)) {
        let uty = if f.is_32bit { "unsigned int" } else { "uint64_t" };
        let l = match &f.lhs {
            IrExpr::UImm(_) | IrExpr::UImm32(_) => f.lhs.clone(),
            IrExpr::Imm(n) if *n >= 0 => {
                if f.is_32bit {
                    IrExpr::UImm32(*n as u32)
                } else {
                    IrExpr::UImm(*n as u64)
                }
            }
            other => IrExpr::Cast {
                ty: uty.to_string(),
                expr: Box::new(other.clone()),
            },
        };
        let r = match &f.rhs {
            IrExpr::UImm(_) | IrExpr::UImm32(_) => f.rhs.clone(),
            IrExpr::Imm(n) if *n >= 0 => {
                if f.is_32bit {
                    IrExpr::UImm32(*n as u32)
                } else {
                    IrExpr::UImm(*n as u64)
                }
            }
            other => IrExpr::Cast {
                ty: uty.to_string(),
                expr: Box::new(other.clone()),
            },
        };
        (l, r)
    } else {
        (f.lhs.clone(), f.rhs.clone())
    };

    (
        IrExpr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        },
        vas,
    )
}

fn shallow_reg_expr(dst: &str, expr: &IrExpr) -> IrExpr {
    match expr {
        IrExpr::Var(_)
        | IrExpr::Imm(_)
        | IrExpr::UImm32(_)
        | IrExpr::UImm(_)
        | IrExpr::FloatImm(_)
        | IrExpr::StrLit { .. }
        | IrExpr::Symbol { .. } => expr.clone(),
        _ => IrExpr::Var(dst.to_string()),
    }
}

fn invalidate_const_on_read(expr: &IrExpr, last_const_stmt: &mut FxHashMap<String, usize>) {
    match expr {
        IrExpr::Var(v) => {
            last_const_stmt.remove(v);
        }
        IrExpr::Deref { ptr, .. } | IrExpr::AddrOf(ptr) | IrExpr::Unary { expr: ptr, .. } | IrExpr::Cast { expr: ptr, .. } => {
            invalidate_const_on_read(ptr, last_const_stmt);
        }
        IrExpr::Index { base, index, .. } => {
            invalidate_const_on_read(base, last_const_stmt);
            invalidate_const_on_read(index, last_const_stmt);
        }
        IrExpr::FieldAccess { base, .. } => invalidate_const_on_read(base, last_const_stmt),
        IrExpr::Binary { lhs, rhs, .. } | IrExpr::HighMul { lhs, rhs, .. } => {
            invalidate_const_on_read(lhs, last_const_stmt);
            invalidate_const_on_read(rhs, last_const_stmt);
        }
        IrExpr::Ternary { cond, then_e, else_e } => {
            invalidate_const_on_read(cond, last_const_stmt);
            invalidate_const_on_read(then_e, last_const_stmt);
            invalidate_const_on_read(else_e, last_const_stmt);
        }
        IrExpr::Call { target, args } => {
            if let CallTarget::Indirect(e) = target {
                invalidate_const_on_read(e, last_const_stmt);
            }
            for a in args {
                invalidate_const_on_read(a, last_const_stmt);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn lift_a64_insn(
    ctx: &mut LiftCtx<'_>,
    insn: &Instruction,
    user_comment: Option<String>,
    reg_vals: &mut FxHashMap<String, RegValue>,
    last_flags: &mut Option<FlagState>,
    branch_cond: &mut Option<IrExpr>,
    branch_vas: &mut Vec<u64>,
    switch_expr: &mut Option<IrExpr>,
    last_const_stmt: &mut FxHashMap<String, usize>,
    stmts: &mut Vec<IrStmt>,
) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);

    if insn.kind == InsnKind::Nop || matches!(mn.as_str(), "nop" | "bti" | "hint" | "pacibsp" | "paciasp" | "autibsp" | "autiasp") {
        return;
    }
    if (mn == "sub" || mn == "add")
        && ops.first().is_some_and(|s| s.eq_ignore_ascii_case("sp"))
    {
        return;
    }

    match mn.as_str() {
        "ret" | "retaa" | "retab" => {
            let val = if ctx.writes_ret_reg {
                let rreg = if ctx.ret_is_float { "v0" } else { "x0" };
                if let Some(rv) = reg_vals.get(rreg) {
                    Some(rv.expr.clone())
                } else {
                    ctx.reg_to_var.get(rreg).map(|v| IrExpr::Var(v.clone()))
                }
            } else {
                None
            };
            stmts.push(IrStmt::Return {
                va: insn.va,
                source_vas: vec![insn.va],
                value: val,
                comment: user_comment,
            });
        }
        "bl" | "blr" | "blraa" | "blrab" => {
            let target = ctx.resolve_call_target(insn, reg_vals);
            let args = collect_call_args(ctx, reg_vals, 8);
            for a in &args {
                invalidate_const_on_read(a, last_const_stmt);
            }
            clear_caller_saved(ctx.abi, reg_vals);
            let res = ctx.var_for_reg_write("x0");
            reg_vals.insert("x0".to_string(), RegValue::simple(IrExpr::Var(res.clone()), insn.va));
            last_const_stmt.remove(&res);
            stmts.push(IrStmt::CallStmt {
                va: insn.va,
                source_vas: vec![insn.va],
                result: Some(res),
                target,
                args,
                comment: user_comment,
            });
        }
        "b" | "br" | "braa" | "brab" => {
            if let Some(t) = insn.branch_target {
                let is_tail_call = t < ctx.func_va || t >= ctx.func_end;
                if is_tail_call {
                    ctx.writes_ret_reg = true;
                    let target = ctx.resolve_call_target(insn, reg_vals);
                    let args = collect_call_args(ctx, reg_vals, 8);
                    stmts.push(IrStmt::Return {
                        va: insn.va,
                        source_vas: vec![insn.va],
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
                // Indirect branch: may be switch table or tail-call
                let idx_expr = ops
                    .first()
                    .map(|r| ctx.var_for_reg_read(r, reg_vals))
                    .unwrap_or_else(|| IrExpr::Var("fn_indirect".to_string()));
                *switch_expr = Some(idx_expr.clone());
                branch_vas.push(insn.va);
                ctx.writes_ret_reg = true;
                let target = ctx.resolve_call_target(insn, reg_vals);
                let args = collect_call_args(ctx, reg_vals, 4);
                stmts.push(IrStmt::Return {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    value: Some(IrExpr::Call { target, args }),
                    comment: user_comment,
                });
            }
        }
        "cbz" | "cbnz" if ops.len() >= 2 => {
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            invalidate_const_on_read(&lhs, last_const_stmt);
            let op = if mn == "cbz" { "==" } else { "!=" };
            let cond = IrExpr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(IrExpr::Imm(0)),
            };
            *branch_cond = Some(cond.clone());
            branch_vas.push(insn.va);
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    cond,
                    target_va: t,
                });
            }
        }
        "tbz" | "tbnz" if ops.len() >= 3 => {
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            invalidate_const_on_read(&lhs, last_const_stmt);
            let bit = parse_imm(&ops[1]).unwrap_or(0) as u64 & 63;
            let mask_expr = if bit < 32 {
                IrExpr::UImm32(1u32 << bit)
            } else {
                IrExpr::UImm(1u64 << bit)
            };
            let masked = IrExpr::Binary {
                op: "&",
                lhs: Box::new(lhs),
                rhs: Box::new(mask_expr),
            };
            let op = if mn == "tbz" { "==" } else { "!=" };
            let cond = IrExpr::Binary {
                op,
                lhs: Box::new(masked),
                rhs: Box::new(IrExpr::Imm(0)),
            };
            *branch_cond = Some(cond.clone());
            branch_vas.push(insn.va);
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    cond,
                    target_va: t,
                });
            }
        }
        _ if mn.starts_with("b.") => {
            let cc = mn.strip_prefix("b.").unwrap_or("ne");
            let (cond, mut fvas) = cond_from_flags(cc, last_flags);
            if !fvas.contains(&insn.va) {
                fvas.push(insn.va);
            }
            *branch_cond = Some(cond.clone());
            branch_vas.extend(fvas.iter().copied());
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    source_vas: fvas,
                    cond,
                    target_va: t,
                });
            }
        }
        "adrp" if !ops.is_empty() => {
            let (canon, _) = ctx.canon_reg(&ops[0]);
            if let Some(page) = insn.mem_ref {
                reg_vals.insert(
                    canon,
                    RegValue {
                        expr: IrExpr::UImm(page),
                        const_va: Some(page),
                        adrp_page: Some(page),
                        vas: vec![insn.va],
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
                        vas: vec![insn.va],
                    },
                );
                last_const_stmt.remove(&dst);
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    dst,
                    expr,
                    comment: user_comment,
                });
            }
        }
        "cmp" | "cmn" | "tst" | "fcmp" | "fcmpe" if ops.len() >= 2 => {
            let (_, is32) = ctx.canon_reg(&ops[0]);
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            let mut rhs = if let Some(imm) = parse_imm(&ops[1]) {
                IrExpr::Imm(if mn == "cmn" { -imm } else { imm })
            } else {
                let r = ctx.var_for_reg_read(&ops[1], reg_vals);
                let shifted = apply_a64_shift(r, ops.get(2));
                if mn == "cmn" {
                    IrExpr::Unary {
                        op: "-",
                        expr: Box::new(shifted),
                    }
                } else {
                    shifted
                }
            };
            if mn == "cmp" && ops.len() >= 3 {
                rhs = apply_a64_shift(rhs, ops.get(2));
            }
            invalidate_const_on_read(&lhs, last_const_stmt);
            invalidate_const_on_read(&rhs, last_const_stmt);
            *last_flags = Some(FlagState {
                lhs,
                rhs,
                is_test: mn == "tst",
                is_32bit: is32,
                vas: vec![insn.va],
            });
        }
        "ccmp" | "ccmn" if ops.len() >= 4 => {
            let (_, is32) = ctx.canon_reg(&ops[0]);
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            let rhs = if let Some(imm) = parse_imm(&ops[1]) {
                IrExpr::Imm(if mn == "ccmn" { -imm } else { imm })
            } else {
                ctx.var_for_reg_read(&ops[1], reg_vals)
            };
            let mut vas = last_flags.as_ref().map(|f| f.vas.clone()).unwrap_or_default();
            vas.push(insn.va);
            *last_flags = Some(FlagState {
                lhs,
                rhs,
                is_test: false,
                is_32bit: is32,
                vas,
            });
        }
        "mov" | "movz" | "movn" | "fmov" | "mvn" | "neg" | "negs" | "sxtw" | "uxtw" | "sxth"
        | "uxth" | "sxtb" | "uxtb" | "fabs" | "fneg" | "fcvt" | "scvtf" | "ucvtf" | "fcvtzs"
        | "fcvtzu" | "rev" | "rev16" | "rev32" | "rbit" | "clz"
            if ops.len() >= 2 =>
        {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, is32) = ctx.canon_reg(&ops[0]);
            let (expr, cva, is_const_init) = if let Some(imm) = parse_imm(&ops[1]) {
                let shift = ops
                    .get(2)
                    .and_then(|s| parse_shift_amount(s))
                    .unwrap_or(0) as u64;
                let shifted = (imm as u64).wrapping_shl(shift as u32);
                let val = if mn == "movn" {
                    let inv = !shifted;
                    if is32 { inv & 0xFFFF_FFFF } else { inv }
                } else if is32 {
                    shifted & 0xFFFF_FFFF
                } else {
                    shifted
                };
                let e = if mn == "fmov" {
                    IrExpr::FloatImm(val as f64)
                } else if is32 {
                    if val <= 0x7FFF_FFFF {
                        IrExpr::Imm(val as i64)
                    } else {
                        IrExpr::UImm32(val as u32)
                    }
                } else if (val as i64) >= 0 && val <= 0x7FFF_FFFF {
                    IrExpr::Imm(val as i64)
                } else {
                    IrExpr::UImm(val)
                };
                (e, Some(val), true)
            } else {
                let src_e = ctx.var_for_reg_read(&ops[1], reg_vals);
                invalidate_const_on_read(&src_e, last_const_stmt);
                let e = match mn.as_str() {
                    "mvn" => IrExpr::Unary {
                        op: "~",
                        expr: Box::new(src_e),
                    },
                    "neg" | "negs" | "fneg" => IrExpr::Unary {
                        op: "-",
                        expr: Box::new(src_e),
                    },
                    "sxtw" => IrExpr::Cast {
                        ty: "__int64".to_string(),
                        expr: Box::new(IrExpr::Cast {
                            ty: "int".to_string(),
                            expr: Box::new(src_e),
                        }),
                    },
                    "uxtw" => IrExpr::Cast {
                        ty: "unsigned int".to_string(),
                        expr: Box::new(src_e),
                    },
                    "sxth" => IrExpr::Cast {
                        ty: "short".to_string(),
                        expr: Box::new(src_e),
                    },
                    "uxth" => IrExpr::Cast {
                        ty: "unsigned short".to_string(),
                        expr: Box::new(src_e),
                    },
                    "sxtb" => IrExpr::Cast {
                        ty: "signed char".to_string(),
                        expr: Box::new(src_e),
                    },
                    "uxtb" => IrExpr::Cast {
                        ty: "unsigned char".to_string(),
                        expr: Box::new(src_e),
                    },
                    "scvtf" | "ucvtf" | "fcvt" => IrExpr::Cast {
                        ty: if is32 { "float" } else { "double" }.to_string(),
                        expr: Box::new(src_e),
                    },
                    "fcvtzs" => IrExpr::Cast {
                        ty: if is32 { "int" } else { "__int64" }.to_string(),
                        expr: Box::new(src_e),
                    },
                    "fcvtzu" => IrExpr::Cast {
                        ty: if is32 { "unsigned int" } else { "uint64_t" }.to_string(),
                        expr: Box::new(src_e),
                    },
                    "fabs" => IrExpr::Call {
                        target: CallTarget::Direct {
                            va: 0,
                            name: "fabs".to_string(),
                        },
                        args: vec![src_e],
                    },
                    "rev" | "rev32" => IrExpr::Call {
                        target: CallTarget::Direct {
                            va: 0,
                            name: if is32 || mn == "rev32" {
                                "__builtin_bswap32"
                            } else {
                                "__builtin_bswap64"
                            }
                            .to_string(),
                        },
                        args: vec![src_e],
                    },
                    "rev16" => IrExpr::Call {
                        target: CallTarget::Direct {
                            va: 0,
                            name: "__builtin_bswap16".to_string(),
                        },
                        args: vec![src_e],
                    },
                    "clz" => IrExpr::Call {
                        target: CallTarget::Direct {
                            va: 0,
                            name: if is32 { "__builtin_clz" } else { "__builtin_clzll" }.to_string(),
                        },
                        args: vec![src_e],
                    },
                    _ => src_e,
                };
                (e, None, false)
            };
            if mn == "negs" {
                *last_flags = Some(FlagState {
                    lhs: IrExpr::Var(dst.clone()),
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                    is_32bit: is32,
                    vas: vec![insn.va],
                });
            }
            reg_vals.insert(
                canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: cva,
                    adrp_page: None,
                    vas: vec![insn.va],
                },
            );
            let idx = stmts.len();
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst: dst.clone(),
                expr,
                comment: user_comment,
            });
            if is_const_init {
                last_const_stmt.insert(dst, idx);
            } else {
                last_const_stmt.remove(&dst);
            }
        }
        "movk" if ops.len() >= 2 => {
            let (canon, is32) = ctx.canon_reg(&ops[0]);
            let imm = parse_imm(&ops[1]).unwrap_or(0) as u64;
            let shift = ops
                .get(2)
                .and_then(|s| parse_shift_amount(s))
                .unwrap_or(0) as u64;
            let prev_rv = reg_vals.get(&canon).cloned();
            let prev = prev_rv.as_ref().and_then(|rv| rv.const_va).unwrap_or(0);
            let mut merged_vas = prev_rv.map(|rv| rv.vas).unwrap_or_default();
            if !merged_vas.contains(&insn.va) {
                merged_vas.push(insn.va);
            }
            let mask = !(0xffffu64 << shift);
            let mut combined = (prev & mask) | ((imm & 0xffff) << shift);
            if is32 {
                combined &= 0xFFFF_FFFF;
            }
            let expr = if is32 {
                IrExpr::UImm32(combined as u32)
            } else {
                IrExpr::UImm(combined)
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            reg_vals.insert(
                canon,
                RegValue {
                    expr: expr.clone(),
                    const_va: Some(combined),
                    adrp_page: None,
                    vas: merged_vas.clone(),
                },
            );
            // Fold even across interleaved instructions if `dst` was not read since its mov/movz/movk!
            if let Some(&prev_idx) = last_const_stmt.get(&dst) {
                if let Some(IrStmt::Assign {
                    dst: prev_dst,
                    expr: prev_expr,
                    source_vas: prev_vas,
                    ..
                }) = stmts.get_mut(prev_idx)
                {
                    if *prev_dst == dst {
                        *prev_expr = expr;
                        for v in &merged_vas {
                            if !prev_vas.contains(v) {
                                prev_vas.push(*v);
                            }
                        }
                        return;
                    }
                }
            }
            let idx = stmts.len();
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: merged_vas,
                dst: dst.clone(),
                expr,
                comment: user_comment,
            });
            last_const_stmt.insert(dst, idx);
        }
        "add" | "adds" | "sub" | "subs" | "and" | "ands" | "orr" | "orn" | "eor" | "eon"
        | "bic" | "bics" | "mul" | "lsl" | "lslv" | "lsr" | "lsrv" | "asr" | "asrv" | "ror"
        | "rorv" | "sdiv" | "udiv" | "smull" | "umull" | "smulh" | "umulh" | "fadd" | "fsub"
        | "fmul" | "fdiv"
            if ops.len() >= 3 =>
        {
            let (src_canon, _) = ctx.canon_reg(&ops[1]);
            // ADRP + ADD page+offset resolution
            if mn == "add" {
                if let (Some(rv), Some(imm)) =
                    (reg_vals.get(&src_canon).cloned(), parse_imm(&ops[2]))
                {
                    if let Some(page) = rv.adrp_page {
                        let va = page.wrapping_add_signed(imm);
                        let expr = ctx.resolve_va_expr(va);
                        let dst = ctx.var_for_reg_write(&ops[0]);
                        let (dst_canon, _) = ctx.canon_reg(&ops[0]);
                        let mut vas = rv.vas;
                        if !vas.contains(&insn.va) {
                            vas.push(insn.va);
                        }
                        reg_vals.insert(
                            dst_canon,
                            RegValue {
                                expr: expr.clone(),
                                const_va: Some(va),
                                adrp_page: None,
                                vas: vas.clone(),
                            },
                        );
                        last_const_stmt.remove(&dst);
                        stmts.push(IrStmt::Assign {
                            va: insn.va,
                            source_vas: vas,
                            dst,
                            expr,
                            comment: user_comment,
                        });
                        return;
                    }
                }
            }
            // Stack/FP address-of (`add x0, sp, #0x10` or `sub x0, x29, #0x20`) -> &var_XX
            if (mn == "add" || mn == "sub") && ctx.is_frame_or_sp(&src_canon) {
                if let Some(imm) = parse_imm(&ops[2]) {
                    let signed_off = if mn == "sub" { -imm } else { imm };
                    let sname = ctx.var_for_stack(signed_off, 8);
                    let expr = IrExpr::AddrOf(Box::new(IrExpr::Var(sname)));
                    let dst = ctx.var_for_reg_write(&ops[0]);
                    let (dst_canon, _) = ctx.canon_reg(&ops[0]);
                    reg_vals.insert(dst_canon, RegValue::simple(expr.clone(), insn.va));
                    last_const_stmt.remove(&dst);
                    stmts.push(IrStmt::Assign {
                        va: insn.va,
                        source_vas: vec![insn.va],
                        dst,
                        expr,
                        comment: user_comment,
                    });
                    return;
                }
            }

            let (_, is32) = ctx.canon_reg(&ops[0]);
            let lhs = ctx.var_for_reg_read(&ops[1], reg_vals);
            let mut rhs = if let Some(imm) = parse_imm(&ops[2]) {
                IrExpr::Imm(imm)
            } else {
                ctx.var_for_reg_read(&ops[2], reg_vals)
            };
            rhs = apply_a64_shift(rhs, ops.get(3));
            invalidate_const_on_read(&lhs, last_const_stmt);
            invalidate_const_on_read(&rhs, last_const_stmt);

            let expr = match mn.as_str() {
                "bic" | "bics" => IrExpr::Binary {
                    op: "&",
                    lhs: Box::new(lhs.clone()),
                    rhs: Box::new(IrExpr::Unary {
                        op: "~",
                        expr: Box::new(rhs.clone()),
                    }),
                },
                "orn" => IrExpr::Binary {
                    op: "|",
                    lhs: Box::new(lhs.clone()),
                    rhs: Box::new(IrExpr::Unary {
                        op: "~",
                        expr: Box::new(rhs.clone()),
                    }),
                },
                "eon" => IrExpr::Binary {
                    op: "^",
                    lhs: Box::new(lhs.clone()),
                    rhs: Box::new(IrExpr::Unary {
                        op: "~",
                        expr: Box::new(rhs.clone()),
                    }),
                },
                "smulh" | "umulh" => IrExpr::HighMul {
                    lhs: Box::new(lhs.clone()),
                    rhs: Box::new(rhs.clone()),
                    signed: mn == "smulh",
                    bits: 64,
                },
                "smull" => IrExpr::Binary {
                    op: "*",
                    lhs: Box::new(IrExpr::Cast {
                        ty: "__int64".to_string(),
                        expr: Box::new(lhs.clone()),
                    }),
                    rhs: Box::new(IrExpr::Cast {
                        ty: "__int64".to_string(),
                        expr: Box::new(rhs.clone()),
                    }),
                },
                "umull" => IrExpr::Binary {
                    op: "*",
                    lhs: Box::new(IrExpr::Cast {
                        ty: "uint64_t".to_string(),
                        expr: Box::new(lhs.clone()),
                    }),
                    rhs: Box::new(IrExpr::Cast {
                        ty: "uint64_t".to_string(),
                        expr: Box::new(rhs.clone()),
                    }),
                },
                "ror" | "rorv" => IrExpr::Binary {
                    op: ">>",
                    lhs: Box::new(lhs.clone()),
                    rhs: Box::new(rhs.clone()),
                },
                _ => {
                    let sym = match mn.as_str() {
                        "add" | "adds" | "fadd" => "+",
                        "sub" | "subs" | "fsub" => "-",
                        "and" | "ands" => "&",
                        "orr" => "|",
                        "eor" => "^",
                        "mul" | "fmul" => "*",
                        "sdiv" | "udiv" | "fdiv" => "/",
                        "lsl" | "lslv" => "<<",
                        "lsr" | "lsrv" | "asr" | "asrv" => ">>",
                        _ => "+",
                    };
                    IrExpr::Binary {
                        op: sym,
                        lhs: Box::new(lhs.clone()),
                        rhs: Box::new(rhs.clone()),
                    }
                }
            };

            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            if dst_canon == "xzr" {
                // `subs xzr, a, b` == `cmp`; `ands xzr, a, b` == `tst`
                if mn.ends_with('s') {
                    *last_flags = Some(FlagState {
                        lhs,
                        rhs,
                        is_test: mn == "ands" || mn == "bics",
                        is_32bit: is32,
                        vas: vec![insn.va],
                    });
                }
                return;
            }
            let dst = ctx.var_for_reg_write(&ops[0]);
            if mn.ends_with('s') {
                *last_flags = Some(FlagState {
                    lhs: if mn == "subs" { lhs } else { IrExpr::Var(dst.clone()) },
                    rhs: if mn == "subs" { rhs } else { IrExpr::Imm(0) },
                    is_test: mn == "ands" || mn == "bics",
                    is_32bit: is32,
                    vas: vec![insn.va],
                });
            }
            reg_vals.insert(dst_canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "madd" | "msub" | "smaddl" | "smsubl" | "umaddl" | "umsubl" if ops.len() >= 4 => {
            let a = ctx.var_for_reg_read(&ops[1], reg_vals);
            let b = ctx.var_for_reg_read(&ops[2], reg_vals);
            let (c_canon, _) = ctx.canon_reg(&ops[3]);
            let mul = IrExpr::Binary {
                op: "*",
                lhs: Box::new(a),
                rhs: Box::new(b),
            };
            let is_sub = mn.contains("sub");
            let expr = if c_canon == "xzr" {
                if is_sub {
                    IrExpr::Unary {
                        op: "-",
                        expr: Box::new(mul),
                    }
                } else {
                    mul
                }
            } else {
                let c = ctx.var_for_reg_read(&ops[3], reg_vals);
                IrExpr::Binary {
                    op: if is_sub { "-" } else { "+" },
                    lhs: Box::new(c),
                    rhs: Box::new(mul),
                }
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(dst_canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "ubfx" | "sbfx" | "ubfiz" | "sbfiz" if ops.len() >= 4 => {
            let src = ctx.var_for_reg_read(&ops[1], reg_vals);
            let lsb = parse_imm(&ops[2]).unwrap_or(0) as u64;
            let width = parse_imm(&ops[3]).unwrap_or(1).clamp(1, 63) as u64;
            let mask = if width >= 64 { u64::MAX } else { (1u64 << width) - 1 };
            let mask_expr = if mask <= u32::MAX as u64 {
                IrExpr::UImm32(mask as u32)
            } else {
                IrExpr::UImm(mask)
            };
            let expr = if mn.ends_with("iz") {
                let masked = IrExpr::Binary {
                    op: "&",
                    lhs: Box::new(src),
                    rhs: Box::new(mask_expr),
                };
                if lsb > 0 {
                    IrExpr::Binary {
                        op: "<<",
                        lhs: Box::new(masked),
                        rhs: Box::new(IrExpr::Imm(lsb as i64)),
                    }
                } else {
                    masked
                }
            } else {
                let shifted = if lsb > 0 {
                    IrExpr::Binary {
                        op: ">>",
                        lhs: Box::new(src),
                        rhs: Box::new(IrExpr::Imm(lsb as i64)),
                    }
                } else {
                    src
                };
                IrExpr::Binary {
                    op: "&",
                    lhs: Box::new(shifted),
                    rhs: Box::new(mask_expr),
                }
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(dst_canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "ldr" | "ldur" | "ldrb" | "ldurb" | "ldrh" | "ldurh" | "ldrsw" | "ldrsb" | "ldrsh"
        | "ldar" | "ldarb" | "ldarh" | "ldaxr" | "ldxr"
            if ops.len() >= 2 =>
        {
            let (size, signed) = match mn.as_str() {
                "ldrb" | "ldurb" | "ldarb" => (1, false),
                "ldrsb" => (1, true),
                "ldrh" | "ldurh" | "ldarh" => (2, false),
                "ldrsh" => (2, true),
                "ldrsw" => (4, true),
                _ => {
                    let low = ops[0].to_ascii_lowercase();
                    if low.starts_with('w') || low.starts_with('s') {
                        (4, false)
                    } else {
                        (8, false)
                    }
                }
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            let mut src_vas = vec![insn.va];
            let expr = if let Some(va) = insn.mem_ref {
                ctx.resolve_got_or_rodata_load(va, size, signed)
            } else if let Some(mem) = parse_a64_mem(&ops[1]) {
                if ctx.is_frame_or_sp(&mem.base) && mem.index.is_none() {
                    IrExpr::Var(ctx.var_for_stack(mem.disp, size))
                } else if let Some(rv) = reg_vals.get(&mem.base).cloned() {
                    if let Some(page) = rv.adrp_page {
                        let va = page.wrapping_add_signed(mem.disp);
                        for v in rv.vas {
                            if !src_vas.contains(&v) {
                                src_vas.push(v);
                            }
                        }
                        ctx.resolve_got_or_rodata_load(va, size, signed)
                    } else if let Some(idx_r) = &mem.index {
                        let base_e = ctx.var_for_reg_read(&mem.base, reg_vals);
                        let idx_e = ctx.var_for_reg_read(idx_r, reg_vals);
                        if (1u8 << mem.shift) == size {
                            IrExpr::Index {
                                base: Box::new(base_e),
                                index: Box::new(idx_e),
                                elem_size: size,
                                signed,
                            }
                        } else {
                            let ptr = build_a64_ptr_expr(ctx, &mem, reg_vals);
                            IrExpr::Deref {
                                ptr: Box::new(ptr),
                                size,
                                signed,
                            }
                        }
                    } else {
                        let ptr = build_a64_ptr_expr(ctx, &mem, reg_vals);
                        IrExpr::Deref {
                            ptr: Box::new(ptr),
                            size,
                            signed,
                        }
                    }
                } else if let Some(idx_r) = &mem.index {
                    let base_e = ctx.var_for_reg_read(&mem.base, reg_vals);
                    let idx_e = ctx.var_for_reg_read(idx_r, reg_vals);
                    if (1u8 << mem.shift) == size {
                        IrExpr::Index {
                            base: Box::new(base_e),
                            index: Box::new(idx_e),
                            elem_size: size,
                            signed,
                        }
                    } else {
                        let ptr = build_a64_ptr_expr(ctx, &mem, reg_vals);
                        IrExpr::Deref {
                            ptr: Box::new(ptr),
                            size,
                            signed,
                        }
                    }
                } else {
                    let ptr = build_a64_ptr_expr(ctx, &mem, reg_vals);
                    IrExpr::Deref {
                        ptr: Box::new(ptr),
                        size,
                        signed,
                    }
                }
            } else {
                IrExpr::Var(ops[1].clone())
            };
            invalidate_const_on_read(&expr, last_const_stmt);
            reg_vals.insert(
                dst_canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: None,
                    adrp_page: None,
                    vas: src_vas.clone(),
                },
            );
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: src_vas,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "str" | "stur" | "strb" | "sturb" | "strh" | "sturh" | "stlr" | "stlrb" | "stlrh"
            if ops.len() >= 2 =>
        {
            let size = match mn.as_str() {
                "strb" | "sturb" | "stlrb" => 1,
                "strh" | "sturh" | "stlrh" => 2,
                _ => {
                    let low = ops[0].to_ascii_lowercase();
                    if low.starts_with('w') || low.starts_with('s') {
                        4
                    } else {
                        8
                    }
                }
            };
            let val = ctx.var_for_reg_read(&ops[0], reg_vals);
            invalidate_const_on_read(&val, last_const_stmt);
            if let Some(mem) = parse_a64_mem(&ops[1]) {
                if ctx.is_frame_or_sp(&mem.base) && mem.index.is_none() {
                    let sname = ctx.var_for_stack(mem.disp, size);
                    stmts.push(IrStmt::Assign {
                        va: insn.va,
                        source_vas: vec![insn.va],
                        dst: sname,
                        expr: val,
                        comment: user_comment,
                    });
                } else if let Some(idx_r) = &mem.index {
                    if (1u8 << mem.shift) == size {
                        let base_e = ctx.var_for_reg_read(&mem.base, reg_vals);
                        let idx_e = ctx.var_for_reg_read(idx_r, reg_vals);
                        stmts.push(IrStmt::StoreIndex {
                            va: insn.va,
                            source_vas: vec![insn.va],
                            base: base_e,
                            index: idx_e,
                            elem_size: size,
                            value: val,
                            comment: user_comment,
                        });
                    } else {
                        let ptr = build_a64_ptr_expr(ctx, &mem, reg_vals);
                        stmts.push(IrStmt::Store {
                            va: insn.va,
                            source_vas: vec![insn.va],
                            ptr,
                            size,
                            value: val,
                            comment: user_comment,
                        });
                    }
                } else {
                    let ptr = build_a64_ptr_expr(ctx, &mem, reg_vals);
                    stmts.push(IrStmt::Store {
                        va: insn.va,
                        source_vas: vec![insn.va],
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
            if let Some(mem) = parse_a64_mem(&ops[2]) {
                for (slot_reg, disp) in [(&ops[0], mem.disp), (&ops[1], mem.disp + size as i64)] {
                    if is_load {
                        let dst = ctx.var_for_reg_write(slot_reg.trim());
                        let (dst_canon, _) = ctx.canon_reg(slot_reg.trim());
                        let expr = if ctx.is_frame_or_sp(&mem.base) {
                            IrExpr::Var(ctx.var_for_stack(disp, size))
                        } else {
                            let sub_mem = A64Mem {
                                base: mem.base.clone(),
                                index: None,
                                shift: 0,
                                disp,
                            };
                            IrExpr::Deref {
                                ptr: Box::new(build_a64_ptr_expr(ctx, &sub_mem, reg_vals)),
                                size,
                                signed: false,
                            }
                        };
                        reg_vals.insert(
                            dst_canon,
                            RegValue::simple(shallow_reg_expr(&dst, &expr), insn.va),
                        );
                        last_const_stmt.remove(&dst);
                        stmts.push(IrStmt::Assign {
                            va: insn.va,
                            source_vas: vec![insn.va],
                            dst,
                            expr,
                            comment: None,
                        });
                    } else {
                        let val = ctx.var_for_reg_read(slot_reg.trim(), reg_vals);
                        invalidate_const_on_read(&val, last_const_stmt);
                        if ctx.is_frame_or_sp(&mem.base) {
                            let sname = ctx.var_for_stack(disp, size);
                            stmts.push(IrStmt::Assign {
                                va: insn.va,
                                source_vas: vec![insn.va],
                                dst: sname,
                                expr: val,
                                comment: None,
                            });
                        } else {
                            let sub_mem = A64Mem {
                                base: mem.base.clone(),
                                index: None,
                                shift: 0,
                                disp,
                            };
                            stmts.push(IrStmt::Store {
                                va: insn.va,
                                source_vas: vec![insn.va],
                                ptr: build_a64_ptr_expr(ctx, &sub_mem, reg_vals),
                                size,
                                value: val,
                                comment: None,
                            });
                        }
                    }
                }
            }
        }
        "cset" | "csetm" if ops.len() >= 2 => {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            let (cond, mut vas) = cond_from_flags(&ops[1].to_ascii_lowercase(), last_flags);
            if !vas.contains(&insn.va) {
                vas.push(insn.va);
            }
            let expr = if mn == "csetm" {
                IrExpr::Ternary {
                    cond: Box::new(cond),
                    then_e: Box::new(IrExpr::Imm(-1)),
                    else_e: Box::new(IrExpr::Imm(0)),
                }
            } else {
                cond
            };
            reg_vals.insert(dst_canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vas,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "csel" | "csinc" | "csinv" | "csneg" | "fcsel" if ops.len() >= 4 => {
            let t_e = ctx.var_for_reg_read(&ops[1], reg_vals);
            let mut f_e = ctx.var_for_reg_read(&ops[2], reg_vals);
            f_e = match mn.as_str() {
                "csinc" => IrExpr::Binary {
                    op: "+",
                    lhs: Box::new(f_e),
                    rhs: Box::new(IrExpr::Imm(1)),
                },
                "csinv" => IrExpr::Unary {
                    op: "~",
                    expr: Box::new(f_e),
                },
                "csneg" => IrExpr::Unary {
                    op: "-",
                    expr: Box::new(f_e),
                },
                _ => f_e,
            };
            let (cond, mut vas) = cond_from_flags(&ops[3].to_ascii_lowercase(), last_flags);
            if !vas.contains(&insn.va) {
                vas.push(insn.va);
            }
            let expr = IrExpr::Ternary {
                cond: Box::new(cond),
                then_e: Box::new(t_e),
                else_e: Box::new(f_e),
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(dst_canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vas,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "cinc" | "cinv" | "cneg" if ops.len() >= 3 => {
            let src = ctx.var_for_reg_read(&ops[1], reg_vals);
            let mod_e = match mn.as_str() {
                "cinc" => IrExpr::Binary {
                    op: "+",
                    lhs: Box::new(src.clone()),
                    rhs: Box::new(IrExpr::Imm(1)),
                },
                "cinv" => IrExpr::Unary {
                    op: "~",
                    expr: Box::new(src.clone()),
                },
                _ => IrExpr::Unary {
                    op: "-",
                    expr: Box::new(src.clone()),
                },
            };
            let (cond, mut vas) = cond_from_flags(&ops[2].to_ascii_lowercase(), last_flags);
            if !vas.contains(&insn.va) {
                vas.push(insn.va);
            }
            let expr = IrExpr::Ternary {
                cond: Box::new(cond),
                then_e: Box::new(mod_e),
                else_e: Box::new(src),
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (dst_canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(dst_canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vas,
                dst,
                expr,
                comment: user_comment,
            });
        }
        _ => {
            if let Some(c) = user_comment {
                stmts.push(IrStmt::Comment {
                    va: insn.va,
                    text: c,
                });
            }
        }
    }
}

struct X86Sib {
    base: Option<String>,
    index: Option<String>,
    scale: i64,
    disp: i64,
}

fn parse_x86_sib(op: &str) -> Option<X86Sib> {
    let l = op.find('[')?;
    let r = op.rfind(']')?;
    if r <= l {
        return None;
    }
    let inner = op[l + 1..r].trim();
    // Split on '+' and '-' preserving sign
    let mut base: Option<String> = None;
    let mut index: Option<String> = None;
    let mut scale: i64 = 1;
    let mut disp: i64 = 0;

    let mut cur_sign: i64 = 1;
    let mut tok = String::new();
    let flush = |term: &str,
                 sign: i64,
                 base: &mut Option<String>,
                 index: &mut Option<String>,
                 scale: &mut i64,
                 disp: &mut i64| {
        let t = term.trim();
        if t.is_empty() {
            return;
        }
        if let Some((a, b)) = t.split_once('*') {
            let a = a.trim().to_ascii_lowercase();
            let b = b.trim().to_ascii_lowercase();
            if let Some(sc) = parse_imm(&b) {
                *index = Some(a);
                *scale = sc * sign;
            } else if let Some(sc) = parse_imm(&a) {
                *index = Some(b);
                *scale = sc * sign;
            }
        } else if let Some(imm) = parse_imm(t) {
            *disp = disp.wrapping_add(imm.wrapping_mul(sign));
        } else {
            let r = t.to_ascii_lowercase();
            if base.is_none() && sign > 0 {
                *base = Some(r);
            } else if index.is_none() {
                *index = Some(r);
                *scale = sign;
            }
        }
    };

    for ch in inner.chars() {
        match ch {
            '+' => {
                flush(&tok, cur_sign, &mut base, &mut index, &mut scale, &mut disp);
                tok.clear();
                cur_sign = 1;
            }
            '-' => {
                flush(&tok, cur_sign, &mut base, &mut index, &mut scale, &mut disp);
                tok.clear();
                cur_sign = -1;
            }
            _ => tok.push(ch),
        }
    }
    flush(&tok, cur_sign, &mut base, &mut index, &mut scale, &mut disp);

    Some(X86Sib {
        base,
        index,
        scale,
        disp,
    })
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

/// Computes the address expression represented by `[...]` WITHOUT dereferencing.
fn parse_x86_mem_ptr(
    ctx: &mut LiftCtx<'_>,
    op: &str,
    mem_ref: Option<u64>,
    reg_vals: &FxHashMap<String, RegValue>,
) -> IrExpr {
    if let Some(va) = mem_ref {
        return IrExpr::AddrOf(Box::new(ctx.resolve_va_expr(va)));
    }
    if let Some(sib) = parse_x86_sib(op) {
        // Pure absolute address `[0x404000]`
        if sib.base.is_none() && sib.index.is_none() {
            let va = sib.disp as u64;
            if va > 0x1000 {
                return IrExpr::AddrOf(Box::new(ctx.resolve_va_expr(va)));
            }
            return IrExpr::UImm(va);
        }
        // Stack / Frame pointer slot
        if let Some(ref b) = sib.base {
            let (bc, _) = ctx.canon_reg(b);
            if sib.index.is_none() && ctx.is_frame_or_sp(&bc) {
                if matches!(ctx.arch, Architecture::X86)
                    && bc == "ebp"
                    && sib.disp >= 8
                    && (sib.disp - 8) % 4 == 0
                {
                    let pidx = ((sib.disp - 8) / 4) as usize + 1;
                    return IrExpr::AddrOf(Box::new(IrExpr::Var(ctx.var_for_stack_param(pidx))));
                }
                let sz = x86_op_size(op, ctx.arch);
                return IrExpr::AddrOf(Box::new(IrExpr::Var(ctx.var_for_stack(sib.disp, sz))));
            }
        }
        let mut expr: Option<IrExpr> = sib.base.as_deref().map(|b| ctx.var_for_reg_read(b, reg_vals));
        if let Some(idx_r) = sib.index.as_deref() {
            let mut idx_e = ctx.var_for_reg_read(idx_r, reg_vals);
            if sib.scale.abs() > 1 {
                idx_e = IrExpr::Binary {
                    op: "*",
                    lhs: Box::new(idx_e),
                    rhs: Box::new(IrExpr::Imm(sib.scale.abs())),
                };
            }
            expr = Some(match expr {
                Some(b_e) => IrExpr::Binary {
                    op: if sib.scale < 0 { "-" } else { "+" },
                    lhs: Box::new(b_e),
                    rhs: Box::new(idx_e),
                },
                None => idx_e,
            });
        }
        let mut out = expr.unwrap_or(IrExpr::Imm(0));
        if sib.disp != 0 {
            out = IrExpr::Binary {
                op: if sib.disp > 0 { "+" } else { "-" },
                lhs: Box::new(out),
                rhs: Box::new(IrExpr::Imm(sib.disp.abs())),
            };
        }
        return out;
    }
    IrExpr::Var("mem".to_string())
}

fn parse_seg_mem(op: &str) -> Option<(&'static str, u8, String)> {
    let low = op.to_ascii_lowercase();
    let seg = if low.contains("gs:[") {
        "gs"
    } else if low.contains("fs:[") {
        "fs"
    } else {
        return None;
    };
    let l = op.find('[')?;
    let r = op.rfind(']')?;
    if r <= l {
        return None;
    }
    let inner = op[l + 1..r].trim().to_string();
    let sz = if low.contains("byte ptr") {
        1
    } else if low.contains("word ptr") && !low.contains("dword") && !low.contains("qword") {
        2
    } else if low.contains("dword ptr") {
        4
    } else {
        8
    };
    Some((seg, sz, inner))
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
    if let Some((seg, sz, inner)) = parse_seg_mem(t) {
        let off_expr = parse_imm(&inner)
            .map(IrExpr::Imm)
            .unwrap_or_else(|| ctx.var_for_reg_read(&inner, reg_vals));
        let intrinsic = match (seg, sz) {
            ("gs", 1) => "__readgsbyte",
            ("gs", 2) => "__readgsword",
            ("gs", 4) => "__readgsdword",
            ("gs", _) => "__readgsqword",
            (_, 1) => "__readfsbyte",
            (_, 2) => "__readfsword",
            (_, 8) => "__readfsqword",
            _ => "__readfsdword",
        };
        return IrExpr::Call {
            target: CallTarget::Direct {
                va: 0,
                name: intrinsic.to_string(),
            },
            args: vec![off_expr],
        };
    }
    if t.contains('[') {
        let sz = x86_op_size(t, ctx.arch);
        if let Some(va) = mem_ref {
            return ctx.resolve_got_or_rodata_load(va, sz, false);
        }
        // Check clean indexed array pattern `[base + idx*sz]` (with disp == 0)
        if let Some(sib) = parse_x86_sib(t) {
            if let (Some(b), Some(idx_r)) = (sib.base.as_deref(), sib.index.as_deref()) {
                let (bc, _) = ctx.canon_reg(b);
                if !ctx.is_frame_or_sp(&bc) && sib.disp == 0 && sib.scale == i64::from(sz) {
                    return IrExpr::Index {
                        base: Box::new(ctx.var_for_reg_read(b, reg_vals)),
                        index: Box::new(ctx.var_for_reg_read(idx_r, reg_vals)),
                        elem_size: sz,
                        signed: false,
                    };
                }
            }
        }
        let ptr = parse_x86_mem_ptr(ctx, t, None, reg_vals);
        if let IrExpr::AddrOf(inner) = ptr {
            if matches!(inner.as_ref(), IrExpr::Var(_) | IrExpr::Symbol { .. }) {
                return *inner;
            }
            return IrExpr::Deref {
                ptr: Box::new(IrExpr::AddrOf(inner)),
                size: sz,
                signed: false,
            };
        }
        return IrExpr::Deref {
            ptr: Box::new(ptr),
            size: sz,
            signed: false,
        };
    }
    ctx.var_for_reg_read(t, reg_vals)
}

fn write_x86_mem_stmt(
    ctx: &mut LiftCtx<'_>,
    va: u64,
    dst_op: &str,
    mem_ref: Option<u64>,
    value: IrExpr,
    comment: Option<String>,
    reg_vals: &FxHashMap<String, RegValue>,
) -> IrStmt {
    let sz = x86_op_size(dst_op, ctx.arch);
    if mem_ref.is_none() {
        if let Some(sib) = parse_x86_sib(dst_op) {
            // Stack var direct Assign (`var_18 = val;`)
            if let Some(ref b) = sib.base {
                let (bc, _) = ctx.canon_reg(b);
                if sib.index.is_none() && ctx.is_frame_or_sp(&bc) {
                    let sname = ctx.var_for_stack(sib.disp, sz);
                    return IrStmt::Assign {
                        va,
                        source_vas: vec![va],
                        dst: sname,
                        expr: value,
                        comment,
                    };
                }
            }
            // Indexed array store `((T *)base)[idx] = val;`
            if let (Some(b), Some(idx_r)) = (sib.base.as_deref(), sib.index.as_deref()) {
                let (bc, _) = ctx.canon_reg(b);
                if !ctx.is_frame_or_sp(&bc) && sib.disp == 0 && sib.scale == i64::from(sz) {
                    return IrStmt::StoreIndex {
                        va,
                        source_vas: vec![va],
                        base: ctx.var_for_reg_read(b, reg_vals),
                        index: ctx.var_for_reg_read(idx_r, reg_vals),
                        elem_size: sz,
                        value,
                        comment,
                    };
                }
            }
        }
    }
    let ptr = parse_x86_mem_ptr(ctx, dst_op, mem_ref, reg_vals);
    IrStmt::Store {
        va,
        source_vas: vec![va],
        ptr,
        size: sz,
        value,
        comment,
    }
}

#[allow(clippy::too_many_arguments)]
fn lift_x86_insn(
    ctx: &mut LiftCtx<'_>,
    insn: &Instruction,
    user_comment: Option<String>,
    reg_vals: &mut FxHashMap<String, RegValue>,
    last_flags: &mut Option<FlagState>,
    branch_cond: &mut Option<IrExpr>,
    branch_vas: &mut Vec<u64>,
    switch_expr: &mut Option<IrExpr>,
    x86_pushed_args: &mut Vec<IrExpr>,
    stmts: &mut Vec<IrStmt>,
) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);

    if insn.kind == InsnKind::Nop || matches!(mn.as_str(), "nop" | "endbr64" | "endbr32" | "leave" | "int3") {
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
    if (mn == "sub" || mn == "add" || mn == "and")
        && ops
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("rsp") || s.eq_ignore_ascii_case("esp"))
    {
        if mn == "add" && matches!(ctx.arch, Architecture::X86) {
            x86_pushed_args.clear();
        }
        return;
    }

    match mn.as_str() {
        "ret" | "retn" => {
            let ret_reg = if ctx.ret_is_float {
                ctx.abi.float_ret_reg()
            } else {
                ctx.abi.ret_reg()
            };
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
                source_vas: vec![insn.va],
                value: val,
                comment: user_comment,
            });
        }
        "call" => {
            let target = ctx.resolve_call_target(insn, reg_vals);
            let args = if matches!(ctx.arch, Architecture::X86) {
                // Combine any fastcall/thiscall register args (ecx, edx) + pushed stack args!
                let mut a = Vec::new();
                if let Some(ecx) = reg_vals.get("ecx") {
                    a.push(ecx.expr.clone());
                    if let Some(edx) = reg_vals.get("edx") {
                        a.push(edx.expr.clone());
                    }
                }
                while let Some(arg) = x86_pushed_args.pop() {
                    a.push(arg);
                    if a.len() >= 8 {
                        break;
                    }
                }
                x86_pushed_args.clear();
                a
            } else {
                collect_call_args(ctx, reg_vals, 6)
            };
            clear_caller_saved(ctx.abi, reg_vals);
            let ret_reg = ctx.abi.ret_reg();
            let res = ctx.var_for_reg_write(ret_reg);
            reg_vals.insert(
                ret_reg.to_string(),
                RegValue::simple(IrExpr::Var(res.clone()), insn.va),
            );
            stmts.push(IrStmt::CallStmt {
                va: insn.va,
                source_vas: vec![insn.va],
                result: Some(res),
                target,
                args,
                comment: user_comment,
            });
        }
        "jmp" => {
            if let Some(t) = insn.branch_target {
                let is_tail_call = t < ctx.func_va || t >= ctx.func_end;
                if is_tail_call {
                    ctx.writes_ret_reg = true;
                    let target = ctx.resolve_call_target(insn, reg_vals);
                    let args = collect_call_args(ctx, reg_vals, 6);
                    stmts.push(IrStmt::Return {
                        va: insn.va,
                        source_vas: vec![insn.va],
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
                // Indirect jmp: could be switch table or tail-call
                if let Some(op) = ops.first() {
                    if let Some(sib) = parse_x86_sib(op) {
                        if let Some(idx_r) = sib.index {
                            *switch_expr = Some(ctx.var_for_reg_read(&idx_r, reg_vals));
                            branch_vas.push(insn.va);
                        }
                    } else {
                        *switch_expr = Some(ctx.var_for_reg_read(op, reg_vals));
                        branch_vas.push(insn.va);
                    }
                }
                ctx.writes_ret_reg = true;
                let target = ctx.resolve_call_target(insn, reg_vals);
                let args = collect_call_args(ctx, reg_vals, 4);
                stmts.push(IrStmt::Return {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    value: Some(IrExpr::Call { target, args }),
                    comment: user_comment,
                });
            }
        }
        _ if mn.starts_with('j') => {
            let cc = mn.strip_prefix('j').unwrap_or("ne");
            let (cond, mut fvas) = cond_from_flags(cc, last_flags);
            if !fvas.contains(&insn.va) {
                fvas.push(insn.va);
            }
            *branch_cond = Some(cond.clone());
            branch_vas.extend(fvas.iter().copied());
            if let Some(t) = insn.branch_target {
                stmts.push(IrStmt::CondJump {
                    va: insn.va,
                    source_vas: fvas,
                    cond,
                    target_va: t,
                });
            }
        }
        "cmp" | "test" | "ucomiss" | "ucomisd" | "comiss" | "comisd" if ops.len() >= 2 => {
            let (_, is32) = ctx.canon_reg(&ops[0]);
            let lhs = read_x86_operand(ctx, &ops[0], insn.mem_ref, reg_vals);
            let rhs = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            *last_flags = Some(FlagState {
                lhs,
                rhs,
                is_test: mn == "test",
                is_32bit: is32 || !ctx.abi.is_64bit(),
                vas: vec![insn.va],
            });
        }
        "lea" if ops.len() >= 2 => {
            // FIXED: `lea` computes the effective address WITHOUT dereferencing!
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let (expr, cva) = if let Some(va) = insn.mem_ref {
                let resolved = ctx.resolve_va_expr(va);
                let e = match resolved {
                    IrExpr::StrLit { .. } => resolved,
                    other => IrExpr::AddrOf(Box::new(other)),
                };
                (e, Some(va))
            } else {
                (parse_x86_mem_ptr(ctx, &ops[1], None, reg_vals), None)
            };
            reg_vals.insert(
                canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: cva,
                    adrp_page: None,
                    vas: vec![insn.va],
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "mov" | "movzx" | "movsx" | "movsxd" | "movss" | "movsd" | "movaps" | "movups"
        | "movdqa" | "movdqu" | "cvtsi2sd" | "cvtsd2si" | "cvtsi2ss" | "cvtss2si" | "cvtss2sd"
        | "cvtsd2ss" | "cvttsd2si" | "cvttss2si"
            if ops.len() >= 2 =>
        {
            let mut src = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            src = match mn.as_str() {
                "movzx" => {
                    let sz = x86_op_size(&ops[1], ctx.arch);
                    let ty = match sz {
                        1 => "unsigned char",
                        2 => "unsigned short",
                        _ => "unsigned int",
                    };
                    IrExpr::Cast {
                        ty: ty.to_string(),
                        expr: Box::new(src),
                    }
                }
                "movsx" | "movsxd" => {
                    let sz = x86_op_size(&ops[1], ctx.arch);
                    let ty = match sz {
                        1 => "signed char",
                        2 => "short",
                        _ => "int",
                    };
                    IrExpr::Cast {
                        ty: ty.to_string(),
                        expr: Box::new(src),
                    }
                }
                "cvtsi2sd" | "cvtss2sd" => IrExpr::Cast {
                    ty: "double".to_string(),
                    expr: Box::new(src),
                },
                "cvtsi2ss" | "cvtsd2ss" => IrExpr::Cast {
                    ty: "float".to_string(),
                    expr: Box::new(src),
                },
                "cvtsd2si" | "cvttsd2si" | "cvtss2si" | "cvttss2si" => IrExpr::Cast {
                    ty: "int".to_string(),
                    expr: Box::new(src),
                },
                _ => src,
            };
            if ops[0].contains('[') {
                stmts.push(write_x86_mem_stmt(
                    ctx,
                    insn.va,
                    &ops[0],
                    insn.mem_ref,
                    src,
                    user_comment,
                    reg_vals,
                ));
            } else {
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, _) = ctx.canon_reg(&ops[0]);
                let cva = match &src {
                    IrExpr::Imm(n) => Some(*n as u64),
                    IrExpr::UImm(n) => Some(*n),
                    IrExpr::UImm32(n) => Some(*n as u64),
                    IrExpr::Symbol { va, .. } | IrExpr::StrLit { va, .. } => Some(*va),
                    _ => None,
                };
                reg_vals.insert(
                    canon,
                    RegValue {
                        expr: shallow_reg_expr(&dst, &src),
                        const_va: cva,
                        adrp_page: None,
                        vas: vec![insn.va],
                    },
                );
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    dst,
                    expr: src,
                    comment: user_comment,
                });
            }
        }
        "xor" | "xorps" | "xorpd" | "pxor"
            if ops.len() >= 2 && ops[0].eq_ignore_ascii_case(&ops[1]) =>
        {
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let zero = if mn == "xor" {
                IrExpr::Imm(0)
            } else {
                IrExpr::FloatImm(0.0)
            };
            reg_vals.insert(
                canon,
                RegValue {
                    expr: zero.clone(),
                    const_va: Some(0),
                    adrp_page: None,
                    vas: vec![insn.va],
                },
            );
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr: zero,
                comment: user_comment,
            });
        }
        "inc" | "dec" | "neg" | "not" | "bswap" if !ops.is_empty() => {
            let cur = read_x86_operand(ctx, &ops[0], insn.mem_ref, reg_vals);
            let expr = match mn.as_str() {
                "inc" => IrExpr::Binary {
                    op: "+",
                    lhs: Box::new(cur),
                    rhs: Box::new(IrExpr::Imm(1)),
                },
                "dec" => IrExpr::Binary {
                    op: "-",
                    lhs: Box::new(cur),
                    rhs: Box::new(IrExpr::Imm(1)),
                },
                "neg" => IrExpr::Unary {
                    op: "-",
                    expr: Box::new(cur),
                },
                "not" => IrExpr::Unary {
                    op: "~",
                    expr: Box::new(cur),
                },
                "bswap" => {
                    let (_, is32) = ctx.canon_reg(&ops[0]);
                    IrExpr::Call {
                        target: CallTarget::Direct {
                            va: 0,
                            name: if is32 || !ctx.abi.is_64bit() {
                                "__builtin_bswap32"
                            } else {
                                "__builtin_bswap64"
                            }
                            .to_string(),
                        },
                        args: vec![cur],
                    }
                }
                _ => cur,
            };
            if ops[0].contains('[') {
                *last_flags = Some(FlagState {
                    lhs: expr.clone(),
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                    is_32bit: x86_op_size(&ops[0], ctx.arch) <= 4,
                    vas: vec![insn.va],
                });
                stmts.push(write_x86_mem_stmt(
                    ctx,
                    insn.va,
                    &ops[0],
                    insn.mem_ref,
                    expr,
                    user_comment,
                    reg_vals,
                ));
            } else {
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, is32) = ctx.canon_reg(&ops[0]);
                *last_flags = Some(FlagState {
                    lhs: IrExpr::Var(dst.clone()),
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                    is_32bit: is32 || !ctx.abi.is_64bit(),
                    vas: vec![insn.va],
                });
                reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    dst,
                    expr,
                    comment: user_comment,
                });
            }
        }
        "imul" if ops.len() == 3 => {
            let lhs = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            let rhs = read_x86_operand(ctx, &ops[2], None, reg_vals);
            let expr = IrExpr::Binary {
                op: "*",
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "mul" | "imul" if ops.len() == 1 => {
            // 1-operand widening multiply: rdx:rax = rax * op0 (used in magic division!)
            let acc = if ctx.abi.is_64bit() { "rax" } else { "eax" };
            let hi = if ctx.abi.is_64bit() { "rdx" } else { "edx" };
            let lhs = ctx.var_for_reg_read(acc, reg_vals);
            let rhs = read_x86_operand(ctx, &ops[0], insn.mem_ref, reg_vals);
            let bits = if !ctx.abi.is_64bit() || ctx.canon_reg(&ops[0]).1 {
                32
            } else {
                64
            };
            let hi_dst = ctx.var_for_reg_write(hi);
            let lo_dst = ctx.var_for_reg_write(acc);
            let hi_expr = IrExpr::HighMul {
                lhs: Box::new(lhs.clone()),
                rhs: Box::new(rhs.clone()),
                signed: mn == "imul",
                bits,
            };
            let lo_expr = IrExpr::Binary {
                op: "*",
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
            reg_vals.insert(hi.to_string(), RegValue::simple(hi_expr.clone(), insn.va));
            reg_vals.insert(acc.to_string(), RegValue::simple(IrExpr::Var(lo_dst.clone()), insn.va));
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst: hi_dst,
                expr: hi_expr,
                comment: None,
            });
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst: lo_dst,
                expr: lo_expr,
                comment: user_comment,
            });
        }
        "idiv" | "div" if ops.len() == 1 => {
            let acc = if ctx.abi.is_64bit() { "rax" } else { "eax" };
            let rem = if ctx.abi.is_64bit() { "rdx" } else { "edx" };
            let dividend = ctx.var_for_reg_read(acc, reg_vals);
            let divisor = read_x86_operand(ctx, &ops[0], insn.mem_ref, reg_vals);
            let q_dst = ctx.var_for_reg_write(acc);
            let r_dst = ctx.var_for_reg_write(rem);
            let q_expr = IrExpr::Binary {
                op: "/",
                lhs: Box::new(dividend.clone()),
                rhs: Box::new(divisor.clone()),
            };
            let r_expr = IrExpr::Binary {
                op: "%",
                lhs: Box::new(dividend),
                rhs: Box::new(divisor),
            };
            reg_vals.insert(acc.to_string(), RegValue::simple(IrExpr::Var(q_dst.clone()), insn.va));
            reg_vals.insert(rem.to_string(), RegValue::simple(IrExpr::Var(r_dst.clone()), insn.va));
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst: q_dst,
                expr: q_expr,
                comment: user_comment,
            });
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst: r_dst,
                expr: r_expr,
                comment: None,
            });
        }
        "cdq" | "cqo" | "cdqe" | "cwde" | "cbw" => {
            // Sign extension helper for idiv / widening; don't pollute output with fake vars
        }
        "add" | "sub" | "and" | "or" | "xor" | "shl" | "sal" | "shr" | "sar" | "rol" | "ror"
        | "imul" | "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss"
        | "divsd" | "adc" | "sbb"
            if ops.len() >= 2 =>
        {
            if mn == "sbb" && ops[0].eq_ignore_ascii_case(&ops[1]) {
                // Classic `sbb eax, eax` -> `-(cf)` idiom
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, _) = ctx.canon_reg(&ops[0]);
                let (cond, mut vas) = cond_from_flags("b", last_flags);
                if !vas.contains(&insn.va) {
                    vas.push(insn.va);
                }
                let expr = IrExpr::Unary {
                    op: "-",
                    expr: Box::new(cond),
                };
                reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    source_vas: vas,
                    dst,
                    expr,
                    comment: user_comment,
                });
                return;
            }
            let lhs = read_x86_operand(ctx, &ops[0], None, reg_vals);
            let rhs = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            let sym = match mn.as_str() {
                "add" | "adc" | "addss" | "addsd" => "+",
                "sub" | "sbb" | "subss" | "subsd" => "-",
                "and" => "&",
                "or" => "|",
                "xor" => "^",
                "shl" | "sal" | "rol" => "<<",
                "shr" | "sar" | "ror" => ">>",
                "imul" | "mulss" | "mulsd" => "*",
                "divss" | "divsd" => "/",
                _ => "+",
            };
            let expr = IrExpr::Binary {
                op: sym,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
            if ops[0].contains('[') {
                // FIXED: actually emit the memory Store / stack var Assign!
                *last_flags = Some(FlagState {
                    lhs: expr.clone(),
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                    is_32bit: x86_op_size(&ops[0], ctx.arch) <= 4,
                    vas: vec![insn.va],
                });
                stmts.push(write_x86_mem_stmt(
                    ctx,
                    insn.va,
                    &ops[0],
                    insn.mem_ref,
                    expr,
                    user_comment,
                    reg_vals,
                ));
            } else {
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, is32) = ctx.canon_reg(&ops[0]);
                *last_flags = Some(FlagState {
                    lhs: IrExpr::Var(dst.clone()),
                    rhs: IrExpr::Imm(0),
                    is_test: false,
                    is_32bit: is32 || !ctx.abi.is_64bit(),
                    vas: vec![insn.va],
                });
                reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    dst,
                    expr,
                    comment: user_comment,
                });
            }
        }
        _ if mn.starts_with("cmov") && ops.len() >= 2 => {
            let cc = mn.strip_prefix("cmov").unwrap_or("ne");
            let cur = read_x86_operand(ctx, &ops[0], None, reg_vals);
            let src = read_x86_operand(ctx, &ops[1], insn.mem_ref, reg_vals);
            let (cond, mut vas) = cond_from_flags(cc, last_flags);
            if !vas.contains(&insn.va) {
                vas.push(insn.va);
            }
            let expr = IrExpr::Ternary {
                cond: Box::new(cond),
                then_e: Box::new(src),
                else_e: Box::new(cur),
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vas,
                dst,
                expr,
                comment: user_comment,
            });
        }
        _ if mn.starts_with("set") && !ops.is_empty() => {
            let cc = mn.strip_prefix("set").unwrap_or("ne");
            let (cond, mut vas) = cond_from_flags(cc, last_flags);
            if !vas.contains(&insn.va) {
                vas.push(insn.va);
            }
            if ops[0].contains('[') {
                stmts.push(write_x86_mem_stmt(
                    ctx,
                    insn.va,
                    &ops[0],
                    insn.mem_ref,
                    cond,
                    user_comment,
                    reg_vals,
                ));
            } else {
                let dst = ctx.var_for_reg_write(&ops[0]);
                let (canon, _) = ctx.canon_reg(&ops[0]);
                reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
                stmts.push(IrStmt::Assign {
                    va: insn.va,
                    source_vas: vas,
                    dst,
                    expr: cond,
                    comment: user_comment,
                });
            }
        }
        "rep" | "repe" | "repz" | "repne" | "repnz" => {
            let op_low = insn.operands.to_ascii_lowercase();
            let (dst_r, src_r, val_r, cnt_r) = if ctx.abi.is_64bit() {
                ("rdi", "rsi", "rax", "rcx")
            } else {
                ("edi", "esi", "eax", "ecx")
            };
            let elem_sz = if op_low.starts_with("movsq") || op_low.starts_with("stosq") || op_low.starts_with("cmpsq") {
                8i64
            } else if op_low.starts_with("movsd") || op_low.starts_with("stosd") || op_low.starts_with("cmpsd") {
                4
            } else if op_low.starts_with("movsw") || op_low.starts_with("stosw") || op_low.starts_with("cmpsw") {
                2
            } else {
                1
            };
            let cnt = ctx.var_for_reg_read(cnt_r, reg_vals);
            let byte_len = if elem_sz > 1 {
                IrExpr::Binary {
                    op: "*",
                    lhs: Box::new(cnt),
                    rhs: Box::new(IrExpr::Imm(elem_sz)),
                }
            } else {
                cnt
            };
            if op_low.starts_with("stos") {
                let dst = ctx.var_for_reg_read(dst_r, reg_vals);
                let val = ctx.var_for_reg_read(val_r, reg_vals);
                stmts.push(IrStmt::CallStmt {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    result: None,
                    target: CallTarget::Direct {
                        va: 0,
                        name: "memset".to_string(),
                    },
                    args: vec![dst, val, byte_len],
                    comment: user_comment,
                });
            } else if op_low.starts_with("movs") {
                let dst = ctx.var_for_reg_read(dst_r, reg_vals);
                let src = ctx.var_for_reg_read(src_r, reg_vals);
                stmts.push(IrStmt::CallStmt {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    result: None,
                    target: CallTarget::Direct {
                        va: 0,
                        name: "memcpy".to_string(),
                    },
                    args: vec![dst, src, byte_len],
                    comment: user_comment,
                });
            } else if op_low.starts_with("cmps") {
                let dst = ctx.var_for_reg_read(dst_r, reg_vals);
                let src = ctx.var_for_reg_read(src_r, reg_vals);
                let res = ctx.var_for_reg_write(val_r);
                stmts.push(IrStmt::CallStmt {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    result: Some(res),
                    target: CallTarget::Direct {
                        va: 0,
                        name: "memcmp".to_string(),
                    },
                    args: vec![dst, src, byte_len],
                    comment: user_comment,
                });
            }
        }
        "rep movsb" | "rep movsq" | "rep movsd" => {
            let dst = ctx.var_for_reg_read("rdi", reg_vals);
            let src = ctx.var_for_reg_read("rsi", reg_vals);
            let cnt = ctx.var_for_reg_read("rcx", reg_vals);
            stmts.push(IrStmt::CallStmt {
                va: insn.va,
                source_vas: vec![insn.va],
                result: None,
                target: CallTarget::Direct {
                    va: 0,
                    name: "memcpy".to_string(),
                },
                args: vec![dst, src, cnt],
                comment: user_comment,
            });
        }
        "rep stosb" | "rep stosq" | "rep stosd" => {
            let dst = ctx.var_for_reg_read("rdi", reg_vals);
            let val = ctx.var_for_reg_read("rax", reg_vals);
            let cnt = ctx.var_for_reg_read("rcx", reg_vals);
            stmts.push(IrStmt::CallStmt {
                va: insn.va,
                source_vas: vec![insn.va],
                result: None,
                target: CallTarget::Direct {
                    va: 0,
                    name: "memset".to_string(),
                },
                args: vec![dst, val, cnt],
                comment: user_comment,
            });
        }
        _ => {
            if let Some(c) = user_comment {
                stmts.push(IrStmt::Comment {
                    va: insn.va,
                    text: c,
                });
            }
        }
    }
}

fn extract_arm32_reglist(ops: &str) -> Vec<String> {
    let Some(l) = ops.find('{') else {
        return Vec::new();
    };
    let Some(r) = ops.rfind('}') else {
        return Vec::new();
    };
    if r <= l {
        return Vec::new();
    }
    ops[l + 1..r]
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn lift_arm32_insn(
    ctx: &mut LiftCtx<'_>,
    insn: &Instruction,
    user_comment: Option<String>,
    reg_vals: &mut FxHashMap<String, RegValue>,
    last_flags: &mut Option<FlagState>,
    branch_cond: &mut Option<IrExpr>,
    branch_vas: &mut Vec<u64>,
    last_const_stmt: &mut FxHashMap<String, usize>,
    stmts: &mut Vec<IrStmt>,
) {
    let mn = insn.mnemonic.to_ascii_lowercase();
    let ops = split_operands(&insn.operands);

    if insn.kind == InsnKind::Nop || mn == "nop" {
        return;
    }

    // `bx lr` or `pop {..., pc}` -> Return
    let is_arm_ret = insn.kind == InsnKind::Return
        || (mn == "bx" && ops.first().is_some_and(|s| s.eq_ignore_ascii_case("lr")))
        || ((mn == "pop" || mn.starts_with("ldm"))
            && insn.operands.to_ascii_lowercase().contains("pc"));
    if is_arm_ret {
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
            source_vas: vec![insn.va],
            value: val,
            comment: user_comment,
        });
        return;
    }

    if insn.kind == InsnKind::Call || mn == "bl" || mn == "blx" {
        let target = ctx.resolve_call_target(insn, reg_vals);
        let args = collect_call_args(ctx, reg_vals, 4);
        clear_caller_saved(ctx.abi, reg_vals);
        let res = ctx.var_for_reg_write("r0");
        reg_vals.insert("r0".to_string(), RegValue::simple(IrExpr::Var(res.clone()), insn.va));
        last_const_stmt.remove(&res);
        stmts.push(IrStmt::CallStmt {
            va: insn.va,
            source_vas: vec![insn.va],
            result: Some(res),
            target,
            args,
            comment: user_comment,
        });
        return;
    }

    if (mn == "cbz" || mn == "cbnz") && ops.len() >= 2 {
        let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
        let cond = IrExpr::Binary {
            op: if mn == "cbz" { "==" } else { "!=" },
            lhs: Box::new(lhs),
            rhs: Box::new(IrExpr::Imm(0)),
        };
        *branch_cond = Some(cond.clone());
        branch_vas.push(insn.va);
        if let Some(t) = insn.branch_target {
            stmts.push(IrStmt::CondJump {
                va: insn.va,
                source_vas: vec![insn.va],
                cond,
                target_va: t,
            });
        }
        return;
    }

    if insn.kind == InsnKind::CondBranch {
        let cc = mn
            .trim_start_matches('b')
            .trim_end_matches(".w")
            .trim_end_matches(".n");
        let (cond, mut fvas) = cond_from_flags(cc, last_flags);
        if !fvas.contains(&insn.va) {
            fvas.push(insn.va);
        }
        *branch_cond = Some(cond.clone());
        branch_vas.extend(fvas.iter().copied());
        if let Some(t) = insn.branch_target {
            stmts.push(IrStmt::CondJump {
                va: insn.va,
                source_vas: fvas,
                cond,
                target_va: t,
            });
        }
        return;
    }

    if insn.kind == InsnKind::Branch || mn == "b" || mn == "b.w" || mn == "b.n" {
        if let Some(t) = insn.branch_target {
            if t < ctx.func_va || t >= ctx.func_end {
                ctx.writes_ret_reg = true;
                let target = ctx.resolve_call_target(insn, reg_vals);
                let args = collect_call_args(ctx, reg_vals, 4);
                stmts.push(IrStmt::Return {
                    va: insn.va,
                    source_vas: vec![insn.va],
                    value: Some(IrExpr::Call { target, args }),
                    comment: user_comment,
                });
            } else {
                stmts.push(IrStmt::Jump {
                    va: insn.va,
                    target_va: t,
                });
            }
        }
        return;
    }

    // Strip optional `.w`/`.n` and `s` flag suffix for ALU matching
    let base_mn = mn.trim_end_matches(".w").trim_end_matches(".n");
    let sets_flags = base_mn.ends_with('s')
        && !matches!(base_mn, "cmp" | "cmn" | "tst" | "teq" | "mrs" | "cps");
    let alu = if sets_flags {
        &base_mn[..base_mn.len() - 1]
    } else {
        base_mn
    };

    match alu {
        "cmp" | "cmn" | "tst" | "teq" if ops.len() >= 2 => {
            let lhs = ctx.var_for_reg_read(&ops[0], reg_vals);
            let rhs = parse_imm(&ops[1])
                .map(|n| IrExpr::Imm(if alu == "cmn" { -n } else { n }))
                .unwrap_or_else(|| ctx.var_for_reg_read(&ops[1], reg_vals));
            *last_flags = Some(FlagState {
                lhs,
                rhs,
                is_test: alu == "tst",
                is_32bit: true,
                vas: vec![insn.va],
            });
        }
        "mov" | "movw" | "mvn" if ops.len() >= 2 => {
            if alu == "mov" && ops[0].eq_ignore_ascii_case(&ops[1]) {
                return;
            }
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let (expr, cva, is_const) = if let Some(imm) = parse_imm(&ops[1]) {
                let v = if alu == "mvn" { !imm } else { imm };
                (IrExpr::Imm(v), Some(v as u64), true)
            } else {
                let s = ctx.var_for_reg_read(&ops[1], reg_vals);
                let e = if alu == "mvn" {
                    IrExpr::Unary {
                        op: "~",
                        expr: Box::new(s),
                    }
                } else {
                    s
                };
                (e, None, false)
            };
            reg_vals.insert(
                canon,
                RegValue {
                    expr: shallow_reg_expr(&dst, &expr),
                    const_va: cva,
                    adrp_page: None,
                    vas: vec![insn.va],
                },
            );
            let idx = stmts.len();
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst: dst.clone(),
                expr,
                comment: user_comment,
            });
            if is_const {
                last_const_stmt.insert(dst, idx);
            } else {
                last_const_stmt.remove(&dst);
            }
        }
        "movt" if ops.len() >= 2 => {
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let hi = (parse_imm(&ops[1]).unwrap_or(0) as u32) << 16;
            let prev_rv = reg_vals.get(&canon).cloned();
            let lo = prev_rv
                .as_ref()
                .and_then(|rv| rv.const_va)
                .unwrap_or(0) as u32
                & 0xFFFF;
            let combined = hi | lo;
            let mut merged_vas = prev_rv.map(|rv| rv.vas).unwrap_or_default();
            if !merged_vas.contains(&insn.va) {
                merged_vas.push(insn.va);
            }
            let expr = IrExpr::UImm32(combined);
            let dst = ctx.var_for_reg_write(&ops[0]);
            reg_vals.insert(
                canon,
                RegValue {
                    expr: expr.clone(),
                    const_va: Some(combined as u64),
                    adrp_page: None,
                    vas: merged_vas.clone(),
                },
            );
            if let Some(&prev_idx) = last_const_stmt.get(&dst) {
                if let Some(IrStmt::Assign {
                    dst: prev_dst,
                    expr: prev_expr,
                    source_vas: prev_vas,
                    ..
                }) = stmts.get_mut(prev_idx)
                {
                    if *prev_dst == dst {
                        *prev_expr = expr;
                        for v in &merged_vas {
                            if !prev_vas.contains(v) {
                                prev_vas.push(*v);
                            }
                        }
                        return;
                    }
                }
            }
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: merged_vas,
                dst,
                expr,
                comment: user_comment,
            });
        }
        "add" | "sub" | "rsb" | "mul" | "and" | "orr" | "eor" | "bic" | "lsl" | "lsr" | "asr"
            if ops.len() >= 2 =>
        {
            if (alu == "add" || alu == "sub")
                && ops[0].eq_ignore_ascii_case("sp")
            {
                return;
            }
            let (lhs, rhs) = if ops.len() >= 3 {
                let l = ctx.var_for_reg_read(&ops[1], reg_vals);
                let r = parse_imm(&ops[2])
                    .map(IrExpr::Imm)
                    .unwrap_or_else(|| ctx.var_for_reg_read(&ops[2], reg_vals));
                (l, r)
            } else {
                let l = ctx.var_for_reg_read(&ops[0], reg_vals);
                let r = parse_imm(&ops[1])
                    .map(IrExpr::Imm)
                    .unwrap_or_else(|| ctx.var_for_reg_read(&ops[1], reg_vals));
                (l, r)
            };
            let expr = match alu {
                "rsb" => IrExpr::Binary {
                    op: "-",
                    lhs: Box::new(rhs),
                    rhs: Box::new(lhs),
                },
                "bic" => IrExpr::Binary {
                    op: "&",
                    lhs: Box::new(lhs),
                    rhs: Box::new(IrExpr::Unary {
                        op: "~",
                        expr: Box::new(rhs),
                    }),
                },
                _ => {
                    let sym = match alu {
                        "add" => "+",
                        "sub" => "-",
                        "mul" => "*",
                        "and" => "&",
                        "orr" => "|",
                        "eor" => "^",
                        "lsl" => "<<",
                        "lsr" | "asr" => ">>",
                        _ => "+",
                    };
                    IrExpr::Binary {
                        op: sym,
                        lhs: Box::new(lhs),
                        rhs: Box::new(rhs),
                    }
                }
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            if sets_flags {
                *last_flags = Some(FlagState {
                    lhs: IrExpr::Var(dst.clone()),
                    rhs: IrExpr::Imm(0),
                    is_test: alu == "and",
                    is_32bit: true,
                    vas: vec![insn.va],
                });
            }
            reg_vals.insert(canon, RegValue::simple(IrExpr::Var(dst.clone()), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" if ops.len() >= 2 => {
            let (size, signed) = match alu {
                "ldrb" => (1, false),
                "ldrsb" => (1, true),
                "ldrh" => (2, false),
                "ldrsh" => (2, true),
                _ => (4, false),
            };
            let dst = ctx.var_for_reg_write(&ops[0]);
            let (canon, _) = ctx.canon_reg(&ops[0]);
            let expr = if let Some(va) = insn.mem_ref {
                ctx.resolve_got_or_rodata_load(va, size, signed)
            } else if let Some(mem) = parse_a64_mem(&ops[1]) {
                let (bc, _) = ctx.canon_reg(&mem.base);
                if ctx.is_frame_or_sp(&bc) && mem.index.is_none() {
                    IrExpr::Var(ctx.var_for_stack(mem.disp, size))
                } else {
                    IrExpr::Deref {
                        ptr: Box::new(build_a64_ptr_expr(ctx, &mem, reg_vals)),
                        size,
                        signed,
                    }
                }
            } else {
                IrExpr::Var(ops[1].clone())
            };
            reg_vals.insert(canon, RegValue::simple(shallow_reg_expr(&dst, &expr), insn.va));
            last_const_stmt.remove(&dst);
            stmts.push(IrStmt::Assign {
                va: insn.va,
                source_vas: vec![insn.va],
                dst,
                expr,
                comment: user_comment,
            });
        }
        "str" | "strb" | "strh" if ops.len() >= 2 => {
            let size = match alu {
                "strb" => 1,
                "strh" => 2,
                _ => 4,
            };
            let val = ctx.var_for_reg_read(&ops[0], reg_vals);
            if let Some(mem) = parse_a64_mem(&ops[1]) {
                let (bc, _) = ctx.canon_reg(&mem.base);
                if ctx.is_frame_or_sp(&bc) && mem.index.is_none() {
                    let sname = ctx.var_for_stack(mem.disp, size);
                    stmts.push(IrStmt::Assign {
                        va: insn.va,
                        source_vas: vec![insn.va],
                        dst: sname,
                        expr: val,
                        comment: user_comment,
                    });
                } else {
                    stmts.push(IrStmt::Store {
                        va: insn.va,
                        source_vas: vec![insn.va],
                        ptr: build_a64_ptr_expr(ctx, &mem, reg_vals),
                        size,
                        value: val,
                        comment: user_comment,
                    });
                }
            }
        }
        _ => {
            if let Some(c) = user_comment {
                stmts.push(IrStmt::Comment {
                    va: insn.va,
                    text: c,
                });
            }
        }
    }
}
