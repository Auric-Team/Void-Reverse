use crate::core::types::{Architecture, InsnKind, Instruction, MemOperand};
use iced_x86::{
    Decoder as X86Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter,
    Instruction as X86Insn, Mnemonic, OpKind, Register,
};
use rustc_hash::FxHashMap;
use yaxpeax_arch::{Decoder, LengthedInstruction, U8Reader};
use yaxpeax_arm::armv7::InstDecoder as Arm32Decoder;
use yaxpeax_arm::armv8::a64::{
    InstDecoder as A64Decoder, Instruction as A64Insn, Opcode as A64Op, Operand as A64Operand,
};

pub fn disassemble_range(
    arch: &Architecture,
    bytes: &[u8],
    base_va: u64,
    symbol_map: Option<&FxHashMap<u64, String>>,
) -> Vec<Instruction> {
    disassemble_range_fast(arch, bytes, base_va, symbol_map, true)
}

/// Disassembles a byte slice; when `collect_regs` is false, skips per-instruction
/// `Vec<String>` register allocations (eliminating tens of millions of heap allocs on
/// 45MB+ binaries like libil2cpp.so).
pub fn disassemble_range_fast(
    arch: &Architecture,
    bytes: &[u8],
    base_va: u64,
    symbol_map: Option<&FxHashMap<u64, String>>,
    collect_regs: bool,
) -> Vec<Instruction> {
    match arch {
        Architecture::AArch64 => disasm_aarch64(bytes, base_va, symbol_map, collect_regs),
        Architecture::X86_64 => disasm_x86(bytes, base_va, 64, symbol_map, collect_regs),
        Architecture::X86 => disasm_x86(bytes, base_va, 32, symbol_map, collect_regs),
        Architecture::Arm32 => disasm_arm32(bytes, base_va, symbol_map),
        Architecture::Unknown(_) => Vec::new(),
    }
}

fn a64_reg_name(reg: u16, is_64: bool, is_sp: bool) -> String {
    if reg == 31 {
        if is_sp {
            return if is_64 { "sp" } else { "wsp" }.to_string();
        }
        return if is_64 { "xzr" } else { "wzr" }.to_string();
    }
    if is_64 {
        format!("x{reg}")
    } else {
        format!("w{reg}")
    }
}

fn classify_a64(op: A64Op) -> InsnKind {
    match op {
        A64Op::BL | A64Op::BLR | A64Op::BLRAA | A64Op::BLRAB | A64Op::BLRAAZ | A64Op::BLRABZ => {
            InsnKind::Call
        }
        A64Op::B | A64Op::BR | A64Op::BRAA | A64Op::BRAB | A64Op::BRAAZ | A64Op::BRABZ => {
            InsnKind::Branch
        }
        A64Op::Bcc(_) | A64Op::CBZ | A64Op::CBNZ | A64Op::TBZ | A64Op::TBNZ => {
            InsnKind::CondBranch
        }
        A64Op::RET | A64Op::RETAA | A64Op::RETAB => InsnKind::Return,
        A64Op::SVC
        | A64Op::HVC
        | A64Op::SMC
        | A64Op::BRK
        | A64Op::HLT
        | A64Op::MRS
        | A64Op::MSR
        | A64Op::SYS(_)
        | A64Op::SYSL(_)
        | A64Op::ISB
        | A64Op::DSB(_)
        | A64Op::DMB(_) => InsnKind::System,
        A64Op::LDR
        | A64Op::LDRB
        | A64Op::LDRH
        | A64Op::LDRSB
        | A64Op::LDRSH
        | A64Op::LDRSW
        | A64Op::LDUR
        | A64Op::LDURB
        | A64Op::LDURH
        | A64Op::LDURSB
        | A64Op::LDURSH
        | A64Op::LDURSW
        | A64Op::LDP
        | A64Op::LDPSW
        | A64Op::STR
        | A64Op::STRB
        | A64Op::STRH
        | A64Op::STUR
        | A64Op::STURB
        | A64Op::STURH
        | A64Op::STP
        | A64Op::LDAXR
        | A64Op::LDXR
        | A64Op::STLXR
        | A64Op::STXR
        | A64Op::LDAR
        | A64Op::STLR => InsnKind::DataTransfer,
        A64Op::ADD
        | A64Op::ADDS
        | A64Op::SUB
        | A64Op::SUBS
        | A64Op::ADC
        | A64Op::ADCS
        | A64Op::SBC
        | A64Op::SBCS
        | A64Op::MADD
        | A64Op::MSUB
        | A64Op::SMADDL
        | A64Op::SMSUBL
        | A64Op::UMADDL
        | A64Op::UMSUBL
        | A64Op::AND
        | A64Op::ANDS
        | A64Op::ORR
        | A64Op::ORN
        | A64Op::EOR
        | A64Op::EON
        | A64Op::LSLV
        | A64Op::LSRV
        | A64Op::ASRV
        | A64Op::RORV
        | A64Op::MOVZ
        | A64Op::MOVN
        | A64Op::MOVK
        | A64Op::ADR
        | A64Op::ADRP
        | A64Op::SBFM
        | A64Op::UBFM
        | A64Op::BFM
        | A64Op::CSEL
        | A64Op::CSINC
        | A64Op::CSINV
        | A64Op::CSNEG => InsnKind::Arithmetic,
        _ => InsnKind::Normal,
    }
}

fn a64_mem_size_bytes(op: A64Op, operands_text: &str) -> u8 {
    match op {
        A64Op::LDRB | A64Op::STRB | A64Op::LDURB | A64Op::STURB | A64Op::LDRSB | A64Op::LDURSB => 1,
        A64Op::LDRH | A64Op::STRH | A64Op::LDURH | A64Op::STURH | A64Op::LDRSH | A64Op::LDURSH => 2,
        A64Op::LDRSW | A64Op::LDURSW | A64Op::LDPSW => 4,
        A64Op::LDP | A64Op::STP => {
            let first = operands_text.split(',').next().unwrap_or("").trim();
            if first.starts_with('q') {
                32
            } else if first.starts_with('w') || first.starts_with('s') {
                8
            } else {
                16
            }
        }
        _ => {
            let first = operands_text.split(',').next().unwrap_or("").trim();
            if first.starts_with('q') {
                16
            } else if first.starts_with('w') || first.starts_with('s') {
                4
            } else if first.starts_with('h') {
                2
            } else if first.starts_with('b') {
                1
            } else {
                8
            }
        }
    }
}

fn parse_signed_hex_or_dec(tok: &str) -> Option<i64> {
    let t = tok.trim().trim_start_matches('#').trim();
    if let Some(neg) = t.strip_prefix('-') {
        let nt = neg.trim();
        let mag = if let Some(hex) = nt.strip_prefix("0x").or_else(|| nt.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()?
        } else {
            nt.parse::<u64>().ok()?
        };
        if mag == (i64::MAX as u64) + 1 {
            return Some(i64::MIN);
        }
        return i64::try_from(mag).ok()?.checked_neg();
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

fn parse_bracket_mem_operand(operands: &str, size_bytes: u8) -> Option<MemOperand> {
    let lb = operands.find('[')?;
    let rb = operands[lb..].find(']')? + lb;
    let inner = &operands[lb + 1..rb];
    let parts: Vec<&str> = inner.split(',').map(|p| p.trim()).collect();
    if parts.is_empty() {
        return None;
    }
    let base = Some(parts[0].to_string());
    let mut index = None;
    let mut scale = 1i64;
    let mut disp = 0i64;

    if parts.len() >= 2 {
        if let Some(d) = parse_signed_hex_or_dec(parts[1]) {
            disp = d;
        } else {
            index = Some(parts[1].to_string());
            if parts.len() >= 3 {
                if let Some(rest) = parts[2].strip_prefix("lsl").or_else(|| parts[2].strip_prefix("LSL")) {
                    if let Some(sh) = parse_signed_hex_or_dec(rest) {
                        if (0..=4).contains(&sh) {
                            scale = 1i64 << sh;
                        }
                    }
                }
            }
        }
    }
    // Check post-index offset `[sp], #0x20`
    let after = operands[rb + 1..].trim();
    if disp == 0 {
        if let Some(post) = after.strip_prefix(',') {
            if let Some(d) = parse_signed_hex_or_dec(post.trim()) {
                disp = d;
            }
        }
    }
    Some(MemOperand {
        base,
        index,
        scale,
        disp,
        size_bytes,
    })
}

fn extract_a64_mem_operand(insn: &A64Insn, operands_text: &str) -> Option<Box<MemOperand>> {
    let sz = a64_mem_size_bytes(insn.opcode, operands_text);
    for op in &insn.operands {
        match *op {
            A64Operand::RegPreIndex(base, off, _) => {
                return Some(Box::new(MemOperand {
                    base: Some(a64_reg_name(base, true, true)),
                    index: None,
                    scale: 1,
                    disp: i64::from(off),
                    size_bytes: sz,
                }));
            }
            A64Operand::RegPostIndex(base, off) => {
                return Some(Box::new(MemOperand {
                    base: Some(a64_reg_name(base, true, true)),
                    index: None,
                    scale: 1,
                    disp: i64::from(off),
                    size_bytes: sz,
                }));
            }
            A64Operand::RegRegOffset(base, idx, _, _, shift) => {
                let scale = if (shift as u32) < 63 {
                    1i64 << shift
                } else {
                    1
                };
                return Some(Box::new(MemOperand {
                    base: Some(a64_reg_name(base, true, true)),
                    index: Some(a64_reg_name(idx, true, false)),
                    scale,
                    disp: 0,
                    size_bytes: sz,
                }));
            }
            _ => {}
        }
    }
    if operands_text.contains('[') {
        return parse_bracket_mem_operand(operands_text, sz).map(Box::new);
    }
    None
}

fn replace_pc_relative_token(operands: &str, replacement: &str) -> String {
    // Replaces yaxpeax's `$+0x...` / `$-0x...` / `$` token cleanly while preserving preceding operands (e.g. `x0, $+0x2c`)
    if let Some(pos) = operands.find('$') {
        let end = operands[pos..]
            .find(|c: char| c == ',' || c.is_whitespace())
            .map(|rel| pos + rel)
            .unwrap_or(operands.len());
        let cap = operands.len().saturating_sub(end - pos) + replacement.len();
        let mut out = String::with_capacity(cap);
        out.push_str(&operands[..pos]);
        out.push_str(replacement);
        out.push_str(&operands[end..]);
        out
    } else {
        operands.to_string()
    }
}

fn is_a64_reg_tok(tok: &str) -> bool {
    let t = tok.trim();
    if matches!(t, "sp" | "wsp" | "xzr" | "wzr" | "lr" | "fp") {
        return true;
    }
    if t.len() >= 2 {
        let first = t.as_bytes()[0];
        if matches!(first, b'x' | b'w' | b'v' | b'q' | b'd' | b's' | b'h' | b'b') {
            return t[1..].bytes().all(|c| c.is_ascii_digit());
        }
    }
    false
}

fn analyze_a64_regs_and_delta(
    mnemonic: &str,
    operands: &str,
    kind: InsnKind,
    collect_regs: bool,
) -> (Vec<String>, Vec<String>, Option<i64>, i32) {
    let mut regs_read = Vec::new();
    let mut regs_written = Vec::new();
    let mut immediate = None;
    let mut stack_delta = 0i32;

    // Extract first immediate `#...`
    for part in operands.split(|c: char| c == ',' || c == '[' || c == ']') {
        let p = part.trim();
        if p.starts_with('#') {
            if let Some(v) = parse_signed_hex_or_dec(p) {
                immediate = Some(v);
                break;
            }
        }
    }

    // Stack delta estimation for SP adjustments & pre/post-indexed sp loads/stores
    if mnemonic == "sub" && operands.starts_with("sp, sp,") {
        if let Some(imm) = immediate {
            stack_delta = (imm as i32).saturating_neg();
        }
    } else if mnemonic == "add" && operands.starts_with("sp, sp,") {
        if let Some(imm) = immediate {
            stack_delta = imm as i32;
        }
    } else if operands.contains("[sp,") && operands.contains("]!") {
        if let Some(mem) = parse_bracket_mem_operand(operands, 8) {
            stack_delta = mem.disp as i32;
        }
    } else if operands.contains("[sp],") {
        if let Some(mem) = parse_bracket_mem_operand(operands, 8) {
            stack_delta = mem.disp as i32;
        }
    }

    if !collect_regs {
        return (regs_read, regs_written, immediate, stack_delta);
    }

    // Collect register operands
    let is_store = mnemonic.starts_with("st");
    let is_pair_load = mnemonic.starts_with("ldp");
    let is_read_only = is_store
        || matches!(
            mnemonic,
            "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "cbz" | "cbnz" | "tbz" | "tbnz" | "br" | "blr" | "ret"
        )
        || matches!(kind, InsnKind::Branch | InsnKind::CondBranch);

    let raw_parts: Vec<&str> = operands.split(',').collect();
    for (idx, raw) in raw_parts.iter().enumerate() {
        let cleaned = raw
            .trim()
            .trim_start_matches('[')
            .trim_end_matches('!')
            .trim_end_matches(']')
            .trim();
        let tok = cleaned.split_whitespace().next().unwrap_or("");
        if !is_a64_reg_tok(tok) {
            continue;
        }
        let is_dst = if is_read_only {
            false
        } else if is_pair_load {
            idx == 0 || idx == 1
        } else {
            idx == 0
        };
        if is_dst {
            if !regs_written.iter().any(|r| r == tok) {
                regs_written.push(tok.to_string());
            }
        } else if !regs_read.iter().any(|r| r == tok) {
            regs_read.push(tok.to_string());
        }
    }
    // Pre/post-indexed writeback modifies base register too
    if operands.contains("]!") || operands.contains("],") {
        if let Some(mem) = parse_bracket_mem_operand(operands, 8) {
            if let Some(base) = mem.base {
                if !regs_written.iter().any(|r| r == &base) {
                    regs_written.push(base);
                }
            }
        }
    }

    (regs_read, regs_written, immediate, stack_delta)
}

fn disasm_aarch64(
    bytes: &[u8],
    base_va: u64,
    symbol_map: Option<&FxHashMap<u64, String>>,
    collect_regs: bool,
) -> Vec<Instruction> {
    let decoder = A64Decoder::default();
    let mut out = Vec::with_capacity(bytes.len() / 4);
    let mut off = 0usize;

    while off + 4 <= bytes.len() {
        let va = base_va + off as u64;
        let slice = &bytes[off..off + 4];
        let mut reader = U8Reader::new(slice);
        match decoder.decode(&mut reader) {
            Ok(insn) => {
                let kind = classify_a64(insn.opcode);
                let is_indirect = matches!(
                    insn.opcode,
                    A64Op::BR
                        | A64Op::BLR
                        | A64Op::BRAA
                        | A64Op::BRAB
                        | A64Op::BRAAZ
                        | A64Op::BRABZ
                        | A64Op::BLRAA
                        | A64Op::BLRAB
                        | A64Op::BLRAAZ
                        | A64Op::BLRABZ
                );
                let mut branch_target = None;
                let mut mem_ref = None;

                for op in &insn.operands {
                    if let A64Operand::PCOffset(rel) = *op {
                        match insn.opcode {
                            A64Op::ADRP => {
                                mem_ref = Some((va & !0xfffu64).wrapping_add_signed(rel));
                            }
                            A64Op::ADR => {
                                mem_ref = Some(va.wrapping_add_signed(rel));
                            }
                            A64Op::LDR | A64Op::LDRSW | A64Op::PRFM => {
                                mem_ref = Some(va.wrapping_add_signed(rel));
                            }
                            _ => {
                                branch_target = Some(va.wrapping_add_signed(rel));
                            }
                        }
                    }
                }

                let text = format!("{insn}");
                let (mnemonic, raw_operands) = match text.split_once(' ') {
                    Some((m, rest)) => (m.to_string(), rest.trim().to_string()),
                    None => (text, String::new()),
                };
                let kind = if mnemonic == "nop" { InsnKind::Nop } else { kind };
                let mem_operand = if collect_regs {
                    extract_a64_mem_operand(&insn, &raw_operands)
                } else if raw_operands.contains("[sp") || raw_operands.contains("[x29") {
                    extract_a64_mem_operand(&insn, &raw_operands)
                } else {
                    None
                };

                // Format IDA-style clean operands (replace raw `$+0x...` with target label/hex)
                let resolved_target_name = branch_target
                    .or(mem_ref)
                    .and_then(|t| symbol_map.and_then(|m| m.get(&t)).cloned());

                let operands = if let Some(t) = branch_target {
                    let target_str = if let Some(ref sym) = resolved_target_name {
                        sym.clone()
                    } else if kind == InsnKind::Call {
                        format!("sub_{:X}", t)
                    } else {
                        format!("loc_{:X}", t)
                    };
                    replace_pc_relative_token(&raw_operands, &target_str)
                } else if let Some(m) = mem_ref {
                    let target_str = if insn.opcode == A64Op::ADRP {
                        format!("#0x{:x}", m)
                    } else if let Some(ref sym) = resolved_target_name {
                        sym.clone()
                    } else {
                        format!("0x{:x}", m)
                    };
                    replace_pc_relative_token(&raw_operands, &target_str)
                } else {
                    raw_operands
                };

                let (regs_read, regs_written, immediate, stack_delta) =
                    analyze_a64_regs_and_delta(&mnemonic, &operands, kind, collect_regs);

                // Do NOT emit redundant raw hex comment on branches when operands already show target
                let comment = if branch_target.is_some() {
                    None
                } else if insn.opcode != A64Op::ADRP {
                    resolved_target_name.clone()
                } else {
                    None
                };

                out.push(Instruction {
                    va,
                    bytes: slice.to_vec(),
                    mnemonic,
                    operands,
                    kind,
                    branch_target,
                    mem_ref,
                    mem_operand,
                    comment,
                    stack_delta,
                    regs_read,
                    regs_written,
                    immediate,
                    is_indirect,
                    resolved_target_name,
                });
            }
            Err(_) => {
                let word = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                out.push(Instruction {
                    va,
                    bytes: slice.to_vec(),
                    mnemonic: ".word".to_string(),
                    operands: format!("0x{:08x}", word),
                    kind: InsnKind::Invalid,
                    branch_target: None,
                    mem_ref: None,
                    mem_operand: None,
                    comment: None,
                    stack_delta: 0,
                    regs_read: Vec::new(),
                    regs_written: Vec::new(),
                    immediate: Some(i64::from(word)),
                    is_indirect: false,
                    resolved_target_name: None,
                });
            }
        }
        off += 4;
    }

    out
}

fn classify_x86_mnemonic(insn: &X86Insn) -> InsnKind {
    match insn.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => return InsnKind::Call,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => return InsnKind::Branch,
        FlowControl::ConditionalBranch => return InsnKind::CondBranch,
        FlowControl::Return => return InsnKind::Return,
        FlowControl::Interrupt => return InsnKind::System,
        _ => {}
    }

    match insn.mnemonic() {
        Mnemonic::Nop | Mnemonic::Fnop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => InsnKind::Nop,
        Mnemonic::Syscall
        | Mnemonic::Sysenter
        | Mnemonic::Sysexit
        | Mnemonic::Sysret
        | Mnemonic::Int
        | Mnemonic::Int3
        | Mnemonic::Int1
        | Mnemonic::Ud0
        | Mnemonic::Ud1
        | Mnemonic::Ud2
        | Mnemonic::Hlt
        | Mnemonic::Cpuid
        | Mnemonic::Rdtsc
        | Mnemonic::Rdtscp
        | Mnemonic::Cli
        | Mnemonic::Sti
        | Mnemonic::In
        | Mnemonic::Out => InsnKind::System,
        Mnemonic::Mov
        | Mnemonic::Movzx
        | Mnemonic::Movsx
        | Mnemonic::Movsxd
        | Mnemonic::Lea
        | Mnemonic::Push
        | Mnemonic::Pop
        | Mnemonic::Pusha
        | Mnemonic::Popa
        | Mnemonic::Pushf
        | Mnemonic::Popf
        | Mnemonic::Xchg
        | Mnemonic::Cmpxchg
        | Mnemonic::Cmpxchg8b
        | Mnemonic::Cmpxchg16b
        | Mnemonic::Movaps
        | Mnemonic::Movups
        | Mnemonic::Movapd
        | Mnemonic::Movupd
        | Mnemonic::Movdqa
        | Mnemonic::Movdqu
        | Mnemonic::Movss
        | Mnemonic::Movsd
        | Mnemonic::Movq
        | Mnemonic::Movd
        | Mnemonic::Vmovaps
        | Mnemonic::Vmovups
        | Mnemonic::Vmovdqa
        | Mnemonic::Vmovdqu
        | Mnemonic::Vmovss
        | Mnemonic::Vmovsd
        | Mnemonic::Movsb
        | Mnemonic::Movsw
        | Mnemonic::Movsq
        | Mnemonic::Stosb
        | Mnemonic::Stosw
        | Mnemonic::Stosd
        | Mnemonic::Stosq
        | Mnemonic::Lodsb
        | Mnemonic::Lodsw
        | Mnemonic::Lodsd
        | Mnemonic::Lodsq
        | Mnemonic::Cmove
        | Mnemonic::Cmovne
        | Mnemonic::Cmovl
        | Mnemonic::Cmovle
        | Mnemonic::Cmovg
        | Mnemonic::Cmovge
        | Mnemonic::Cmovb
        | Mnemonic::Cmovbe
        | Mnemonic::Cmova
        | Mnemonic::Cmovae
        | Mnemonic::Cmovs
        | Mnemonic::Cmovns
        | Mnemonic::Sete
        | Mnemonic::Setne
        | Mnemonic::Setl
        | Mnemonic::Setle
        | Mnemonic::Setg
        | Mnemonic::Setge
        | Mnemonic::Setb
        | Mnemonic::Setbe
        | Mnemonic::Seta
        | Mnemonic::Setae
        | Mnemonic::Sets
        | Mnemonic::Setns
        | Mnemonic::Bswap => InsnKind::DataTransfer,
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::Adc
        | Mnemonic::Sbb
        | Mnemonic::Inc
        | Mnemonic::Dec
        | Mnemonic::Neg
        | Mnemonic::Mul
        | Mnemonic::Imul
        | Mnemonic::Div
        | Mnemonic::Idiv
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Not
        | Mnemonic::Shl
        | Mnemonic::Shr
        | Mnemonic::Sar
        | Mnemonic::Sal
        | Mnemonic::Rol
        | Mnemonic::Ror
        | Mnemonic::Shld
        | Mnemonic::Shrd
        | Mnemonic::Cmp
        | Mnemonic::Test
        | Mnemonic::Bt
        | Mnemonic::Bts
        | Mnemonic::Btr
        | Mnemonic::Btc
        | Mnemonic::Bsf
        | Mnemonic::Bsr
        | Mnemonic::Lzcnt
        | Mnemonic::Tzcnt
        | Mnemonic::Popcnt
        | Mnemonic::Cdq
        | Mnemonic::Cdqe
        | Mnemonic::Cqo
        | Mnemonic::Cwde
        | Mnemonic::Cbw
        | Mnemonic::Addss
        | Mnemonic::Subss
        | Mnemonic::Mulss
        | Mnemonic::Divss
        | Mnemonic::Addsd
        | Mnemonic::Subsd
        | Mnemonic::Mulsd
        | Mnemonic::Divsd
        | Mnemonic::Xorps
        | Mnemonic::Xorpd
        | Mnemonic::Pxor
        | Mnemonic::Vxorps
        | Mnemonic::Vxorpd
        | Mnemonic::Vpxor
        | Mnemonic::Comiss
        | Mnemonic::Comisd
        | Mnemonic::Ucomiss
        | Mnemonic::Ucomisd
        | Mnemonic::Xadd => InsnKind::Arithmetic,
        _ => InsnKind::Normal,
    }
}

fn x86_reg_name(reg: Register) -> String {
    format!("{:?}", reg).to_ascii_lowercase()
}

fn x86_immediate(insn: &X86Insn) -> Option<i64> {
    for i in 0..insn.op_count() {
        match insn.op_kind(i) {
            OpKind::Immediate8 => return Some(i64::from(insn.immediate8())),
            OpKind::Immediate8_2nd => return Some(i64::from(insn.immediate8_2nd())),
            OpKind::Immediate16 => return Some(i64::from(insn.immediate16())),
            OpKind::Immediate32 => return Some(i64::from(insn.immediate32())),
            OpKind::Immediate64 => return Some(insn.immediate64() as i64),
            OpKind::Immediate8to16 => return Some(i64::from(insn.immediate8to16())),
            OpKind::Immediate8to32 => return Some(i64::from(insn.immediate8to32())),
            OpKind::Immediate8to64 => return Some(insn.immediate8to64()),
            OpKind::Immediate32to64 => return Some(insn.immediate32to64()),
            _ => {}
        }
    }
    None
}

fn x86_stack_delta(insn: &X86Insn, ptr_sz: i32) -> i32 {
    match insn.mnemonic() {
        Mnemonic::Push => -ptr_sz,
        Mnemonic::Pop => ptr_sz,
        Mnemonic::Sub => {
            if insn.op_count() >= 2
                && insn.op_kind(0) == OpKind::Register
                && matches!(insn.op0_register(), Register::RSP | Register::ESP)
            {
                if let Some(imm) = x86_immediate(insn) {
                    return (imm as i32).saturating_neg();
                }
            }
            0
        }
        Mnemonic::Add => {
            if insn.op_count() >= 2
                && insn.op_kind(0) == OpKind::Register
                && matches!(insn.op0_register(), Register::RSP | Register::ESP)
            {
                if let Some(imm) = x86_immediate(insn) {
                    return imm as i32;
                }
            }
            0
        }
        Mnemonic::Ret => {
            if insn.op_count() >= 1 {
                x86_immediate(insn).unwrap_or(0) as i32
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn disasm_x86(
    bytes: &[u8],
    base_va: u64,
    bitness: u32,
    symbol_map: Option<&FxHashMap<u64, String>>,
    collect_regs: bool,
) -> Vec<Instruction> {
    let mut decoder = X86Decoder::with_ip(bitness, bytes, base_va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_space_after_operand_separator(true);

    let ptr_sz = if bitness == 64 { 8 } else { 4 };
    let mut out = Vec::with_capacity(bytes.len() / 3);
    let mut insn = X86Insn::default();
    let mut formatted = String::new();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        let va = insn.ip();
        let len = insn.len();
        let start = va
            .checked_sub(base_va)
            .and_then(|d| usize::try_from(d).ok())
            .unwrap_or(bytes.len());
        let end = start.saturating_add(len).min(bytes.len());
        let raw = bytes.get(start..end).unwrap_or(&[]).to_vec();

        if insn.is_invalid() {
            out.push(Instruction {
                va,
                bytes: raw.clone(),
                mnemonic: "db".to_string(),
                operands: format!("0x{:02x}", raw.first().copied().unwrap_or(0)),
                kind: InsnKind::Invalid,
                branch_target: None,
                mem_ref: None,
                mem_operand: None,
                comment: None,
                stack_delta: 0,
                regs_read: Vec::new(),
                regs_written: Vec::new(),
                immediate: raw.first().map(|&b| i64::from(b)),
                is_indirect: false,
                resolved_target_name: None,
            });
            continue;
        }

        formatted.clear();
        formatter.format(&insn, &mut formatted);
        let (mnemonic, raw_operands) = match formatted.split_once(' ') {
            Some((m, rest)) => (m.to_string(), rest.trim().to_string()),
            None => (formatted.clone(), String::new()),
        };

        let kind = classify_x86_mnemonic(&insn);
        let is_indirect = matches!(
            insn.flow_control(),
            FlowControl::IndirectCall | FlowControl::IndirectBranch
        );
        let branch_target = match insn.flow_control() {
            FlowControl::Call
            | FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch
                if matches!(
                    insn.op0_kind(),
                    OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
                ) =>
            {
                Some(insn.near_branch_target())
            }
            _ => None,
        };

        let mem_operand = (0..insn.op_count())
            .find(|&i| insn.op_kind(i) == OpKind::Memory)
            .map(|_| {
                Box::new(MemOperand {
                    base: if insn.memory_base() != Register::None {
                        Some(x86_reg_name(insn.memory_base()))
                    } else {
                        None
                    },
                    index: if insn.memory_index() != Register::None {
                        Some(x86_reg_name(insn.memory_index()))
                    } else {
                        None
                    },
                    scale: i64::from(insn.memory_index_scale()),
                    disp: insn.memory_displacement64() as i64,
                    size_bytes: insn.memory_size().size() as u8,
                })
            });

        // RIP-relative OR absolute direct memory reference (including high-bit 64-bit kernel VAs)
        let mem_ref = if insn.is_ip_rel_memory_operand() {
            Some(insn.ip_rel_memory_address())
        } else if let Some(ref m) = mem_operand {
            let udisp = m.disp as u64;
            let valid_abs = if bitness == 64 {
                udisp > 0x1000 && udisp < u64::MAX - 0xFFF
            } else {
                udisp > 0x1000 && udisp < 0xFFFF_F000
            };
            if m.base.is_none() && m.index.is_none() && valid_abs {
                Some(udisp)
            } else {
                None
            }
        } else {
            None
        };

        let immediate = x86_immediate(&insn);
        let stack_delta = x86_stack_delta(&insn, ptr_sz);

        // Extract read/written registers (skipped in fast bulk analysis mode)
        let mut regs_read = Vec::new();
        let mut regs_written = Vec::new();
        if collect_regs {
            let is_read_only_op0 = matches!(
                insn.mnemonic(),
                Mnemonic::Cmp
                    | Mnemonic::Test
                    | Mnemonic::Push
                    | Mnemonic::Call
                    | Mnemonic::Jmp
                    | Mnemonic::Bt
                    | Mnemonic::Comiss
                    | Mnemonic::Comisd
                    | Mnemonic::Ucomiss
                    | Mnemonic::Ucomisd
            );
            let is_rmw_op0 = matches!(
                insn.mnemonic(),
                Mnemonic::Add
                    | Mnemonic::Sub
                    | Mnemonic::Adc
                    | Mnemonic::Sbb
                    | Mnemonic::And
                    | Mnemonic::Or
                    | Mnemonic::Xor
                    | Mnemonic::Shl
                    | Mnemonic::Shr
                    | Mnemonic::Sar
                    | Mnemonic::Rol
                    | Mnemonic::Ror
                    | Mnemonic::Inc
                    | Mnemonic::Dec
                    | Mnemonic::Neg
                    | Mnemonic::Not
            );

            for i in 0..insn.op_count() {
                if insn.op_kind(i) == OpKind::Register {
                    let r = x86_reg_name(insn.op_register(i));
                    if i == 0 && !is_read_only_op0 {
                        if !regs_written.iter().any(|x| x == &r) {
                            regs_written.push(r.clone());
                        }
                        if is_rmw_op0 && !regs_read.iter().any(|x| x == &r) {
                            regs_read.push(r);
                        }
                    } else if !regs_read.iter().any(|x| x == &r) {
                        regs_read.push(r);
                    }
                } else if insn.op_kind(i) == OpKind::Memory {
                    if insn.memory_base() != Register::None {
                        let r = x86_reg_name(insn.memory_base());
                        if !regs_read.iter().any(|x| x == &r) {
                            regs_read.push(r);
                        }
                    }
                    if insn.memory_index() != Register::None {
                        let r = x86_reg_name(insn.memory_index());
                        if !regs_read.iter().any(|x| x == &r) {
                            regs_read.push(r);
                        }
                    }
                }
            }
        }

        let resolved_target_name = branch_target
            .or(mem_ref)
            .and_then(|t| symbol_map.and_then(|m| m.get(&t)).cloned());

        let operands = if let Some(t) = branch_target {
            if let Some(ref sym) = resolved_target_name {
                sym.clone()
            } else if kind == InsnKind::Call {
                format!("sub_{:X}", t)
            } else {
                raw_operands
            }
        } else {
            raw_operands
        };

        let comment = if branch_target.is_some() {
            None
        } else {
            resolved_target_name.clone()
        };

        out.push(Instruction {
            va,
            bytes: raw,
            mnemonic,
            operands,
            kind,
            branch_target,
            mem_ref,
            mem_operand,
            comment,
            stack_delta,
            regs_read,
            regs_written,
            immediate,
            is_indirect,
            resolved_target_name,
        });
    }

    out
}

fn is_arm32_cond_branch(mn: &str) -> bool {
    matches!(
        mn,
        "beq"
            | "bne"
            | "bcs"
            | "bhs"
            | "bcc"
            | "blo"
            | "bmi"
            | "bpl"
            | "bvs"
            | "bvc"
            | "bhi"
            | "bls"
            | "bge"
            | "blt"
            | "bgt"
            | "ble"
            | "cbz"
            | "cbnz"
    )
}

fn classify_arm32(mn: &str, operands: &str) -> InsnKind {
    // Explicit return patterns: `bx lr`, `mov pc, lr`, `pop {..., pc}`, `ldm* sp!, {..., pc}`
    if (mn == "bx" && operands.trim() == "lr")
        || (mn == "mov" && operands.starts_with("pc,") && operands.contains("lr"))
        || ((mn == "pop" || mn.starts_with("ldm")) && operands.contains("pc"))
    {
        return InsnKind::Return;
    }
    if mn == "bl" || mn == "blx" || (mn.starts_with("bl") && mn.len() == 4) {
        return InsnKind::Call;
    }
    if mn == "b" || mn == "bal" || mn == "bx" || mn == "bxj" {
        return InsnKind::Branch;
    }
    if is_arm32_cond_branch(mn) {
        return InsnKind::CondBranch;
    }
    if mn == "nop" {
        return InsnKind::Nop;
    }
    if matches!(mn, "svc" | "swi" | "bkpt" | "mrs" | "msr" | "dmb" | "dsb" | "isb") {
        return InsnKind::System;
    }
    if mn.starts_with("ldr")
        || mn.starts_with("str")
        || mn.starts_with("ldm")
        || mn.starts_with("stm")
        || mn == "push"
        || mn == "pop"
        || mn.starts_with("mov")
        || mn.starts_with("mvn")
    {
        return InsnKind::DataTransfer;
    }
    if mn.starts_with("add")
        || mn.starts_with("sub")
        || mn.starts_with("rsb")
        || mn.starts_with("mul")
        || mn.starts_with("mla")
        || mn.starts_with("and")
        || mn.starts_with("orr")
        || mn.starts_with("eor")
        || mn.starts_with("bic")
        || mn.starts_with("cmp")
        || mn.starts_with("cmn")
        || mn.starts_with("tst")
        || mn.starts_with("teq")
        || mn.starts_with("lsl")
        || mn.starts_with("lsr")
        || mn.starts_with("asr")
        || mn.starts_with("ror")
    {
        return InsnKind::Arithmetic;
    }
    InsnKind::Normal
}

fn disasm_arm32(
    bytes: &[u8],
    base_va: u64,
    symbol_map: Option<&FxHashMap<u64, String>>,
) -> Vec<Instruction> {
    let is_thumb = (base_va & 1) != 0;
    let aligned_base = base_va & !1u64;
    let decoder = if is_thumb {
        Arm32Decoder::default_thumb()
    } else {
        Arm32Decoder::default()
    };

    let mut out = Vec::with_capacity(bytes.len() / 4);
    let mut off = 0usize;

    while off < bytes.len() {
        let step_min = if is_thumb { 2 } else { 4 };
        if off + step_min > bytes.len() {
            break;
        }
        let va = aligned_base + off as u64;
        let max_len = if is_thumb {
            (bytes.len() - off).min(4)
        } else {
            4
        };
        let slice = &bytes[off..off + max_len];
        let mut reader = U8Reader::new(slice);
        match decoder.decode(&mut reader) {
            Ok(insn) => {
                let insn_len = if is_thumb {
                    let l = insn.len().to_const() as usize;
                    if l == 0 { 2 } else { l }
                } else {
                    4
                };
                let Some(raw_slice) = bytes.get(off..off.saturating_add(insn_len)) else {
                    let rem = bytes.len().saturating_sub(off);
                    let raw = bytes.get(off..).unwrap_or(&[]).to_vec();
                    out.push(Instruction {
                        va,
                        bytes: raw.clone(),
                        mnemonic: if rem >= 2 { ".short".to_string() } else { "db".to_string() },
                        operands: if rem >= 2 {
                            format!("0x{:04x}", u16::from_le_bytes([raw[0], raw[1]]))
                        } else {
                            format!("0x{:02x}", raw.first().copied().unwrap_or(0))
                        },
                        kind: InsnKind::Invalid,
                        branch_target: None,
                        mem_ref: None,
                        mem_operand: None,
                        comment: None,
                        stack_delta: 0,
                        regs_read: Vec::new(),
                        regs_written: Vec::new(),
                        immediate: None,
                        is_indirect: false,
                        resolved_target_name: None,
                    });
                    break;
                };
                let raw = raw_slice.to_vec();
                let text = format!("{insn}");
                let (mnemonic, raw_operands) = match text.split_once(' ') {
                    Some((m, rest)) => (m.to_string(), rest.trim().to_string()),
                    None => (text, String::new()),
                };
                let kind = classify_arm32(&mnemonic, &raw_operands);

                let mut branch_target = None;
                let mut mem_ref = None;
                let is_indirect = (mnemonic == "bx" || mnemonic == "blx")
                    && !raw_operands.starts_with('#')
                    && !raw_operands.starts_with('$')
                    && kind != InsnKind::Return;

                // Decode ARM32 & Thumb-1/Thumb-2 B / B<cond> / BL / BLX / CBZ / CBNZ / LDR-PC literal targets
                if !is_thumb && insn_len == 4 {
                    let word = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    let cond = (word >> 28) & 0xF;
                    let op_top = (word >> 25) & 0x7;
                    if op_top == 0b101 {
                        // B / BL (cond != 0xF) or BLX imm (cond == 0xF)
                        let imm24 = (word & 0x00FF_FFFF) as i32;
                        let signed = (imm24 << 8) >> 6; // sign-extend 24-bit and << 2
                        let half = if cond == 0xF {
                            (((word >> 24) & 1) as i32) << 1
                        } else {
                            0
                        };
                        let target = (va.wrapping_add(8)).wrapping_add_signed(i64::from(signed + half));
                        branch_target = Some(target);
                    } else if ((word >> 26) & 0x3) == 0b01
                        && ((word >> 25) & 1) == 0
                        && ((word >> 20) & 1) == 1
                        && ((word >> 16) & 0xF) == 15
                    {
                        // LDR Rd, [pc, #±imm12]
                        let imm12 = i64::from(word & 0xFFF);
                        let add = ((word >> 23) & 1) != 0;
                        let pc_val = (va.wrapping_add(8)) & !3u64;
                        let target = if add {
                            pc_val.wrapping_add(imm12 as u64)
                        } else {
                            pc_val.wrapping_sub(imm12 as u64)
                        };
                        mem_ref = Some(target);
                    }
                } else if is_thumb && insn_len == 2 {
                    let hw = u16::from_le_bytes([raw[0], raw[1]]);
                    if (hw & 0xF800) == 0x4800 {
                        // Thumb-1 LDR Rt, [pc, #imm8*4]
                        let imm = u64::from(hw & 0x00FF) << 2;
                        let pc_aligned = va.wrapping_add(4) & !3u64;
                        mem_ref = Some(pc_aligned.wrapping_add(imm));
                    } else if (hw & 0xF500) == 0xB100 {
                        // Thumb CBZ / CBNZ Rn, label
                        let i_bit = u64::from((hw >> 9) & 1);
                        let imm5 = u64::from((hw >> 3) & 0x1F);
                        let delta = (i_bit << 6) | (imm5 << 1);
                        branch_target = Some(va.wrapping_add(4).wrapping_add(delta));
                    } else if (hw & 0xF000) == 0xD000 && ((hw >> 8) & 0xF) < 0xE {
                        // Thumb-1 B<cond> label
                        let imm8 = i64::from((hw & 0x00FF) as i8);
                        branch_target = Some(va.wrapping_add(4).wrapping_add_signed(imm8 << 1));
                    } else if (hw & 0xF800) == 0xE000 {
                        // Thumb-1 B label (T2)
                        let imm11 = (((hw & 0x07FF) as i32) << 21) >> 20;
                        branch_target = Some(va.wrapping_add(4).wrapping_add_signed(i64::from(imm11)));
                    }
                } else if is_thumb && insn_len == 4 {
                    let hw1 = u16::from_le_bytes([raw[0], raw[1]]);
                    let hw2 = u16::from_le_bytes([raw[2], raw[3]]);
                    if (hw1 & 0xF800) == 0xF000 && (hw2 & 0x8000) != 0 {
                        let s = u32::from((hw1 >> 10) & 1);
                        let j1 = u32::from((hw2 >> 13) & 1);
                        let j2 = u32::from((hw2 >> 11) & 1);
                        let op2 = hw2 & 0xD000;
                        if op2 == 0x9000 || op2 == 0xD000 {
                            // Thumb-2 B.W (T4) / BL (T1)
                            let i1 = (!(j1 ^ s)) & 1;
                            let i2 = (!(j2 ^ s)) & 1;
                            let imm10 = u32::from(hw1 & 0x03FF);
                            let imm11 = u32::from(hw2 & 0x07FF);
                            let raw25 = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                            let signed = ((raw25 << 7) as i32) >> 7;
                            branch_target = Some(va.wrapping_add(4).wrapping_add_signed(i64::from(signed)));
                        } else if (hw2 & 0xD001) == 0xC000 {
                            // Thumb-2 BLX imm (T2)
                            let i1 = (!(j1 ^ s)) & 1;
                            let i2 = (!(j2 ^ s)) & 1;
                            let imm10h = u32::from(hw1 & 0x03FF);
                            let imm10l = u32::from((hw2 >> 1) & 0x03FF);
                            let raw25 = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10h << 12) | (imm10l << 2);
                            let signed = ((raw25 << 7) as i32) >> 7;
                            let pc_aligned = va.wrapping_add(4) & !3u64;
                            branch_target = Some(pc_aligned.wrapping_add_signed(i64::from(signed)));
                        } else if op2 == 0x8000 && ((hw1 >> 6) & 0xE) != 0xE {
                            // Thumb-2 B<cond>.W (T3)
                            let imm6 = u32::from(hw1 & 0x003F);
                            let imm11 = u32::from(hw2 & 0x07FF);
                            let raw21 = (s << 20) | (j2 << 19) | (j1 << 18) | (imm6 << 12) | (imm11 << 1);
                            let signed = ((raw21 << 11) as i32) >> 11;
                            branch_target = Some(va.wrapping_add(4).wrapping_add_signed(i64::from(signed)));
                        }
                    } else if (hw1 & 0xFF7F) == 0xF85F
                        || (hw1 & 0xFE7F) == 0xF81F
                        || (hw1 & 0xFE7F) == 0xF83F
                    {
                        // Thumb-2 LDR/LDRB/LDRSB/LDRH/LDRSH literal [pc, #±imm12]
                        let add = ((hw1 >> 7) & 1) != 0;
                        let imm12 = u64::from(hw2 & 0x0FFF);
                        let pc_aligned = va.wrapping_add(4) & !3u64;
                        mem_ref = Some(if add {
                            pc_aligned.wrapping_add(imm12)
                        } else {
                            pc_aligned.wrapping_sub(imm12)
                        });
                    }
                }

                let mem_operand = if raw_operands.contains('[') {
                    let sz = arm32_mem_size_bytes(&mnemonic);
                    parse_bracket_mem_operand(&raw_operands, sz).map(Box::new)
                } else {
                    None
                };

                let resolved_target_name = branch_target
                    .or(mem_ref)
                    .and_then(|t| symbol_map.and_then(|m| m.get(&t)).cloned());

                let operands = if let Some(t) = branch_target {
                    let target_str = if let Some(ref sym) = resolved_target_name {
                        sym.clone()
                    } else if kind == InsnKind::Call {
                        format!("sub_{:X}", t)
                    } else {
                        format!("loc_{:X}", t)
                    };
                    if raw_operands.contains('$') {
                        replace_pc_relative_token(&raw_operands, &target_str)
                    } else {
                        target_str
                    }
                } else {
                    raw_operands
                };

                let stack_delta = if mnemonic == "push" || mnemonic == "push.w" {
                    let count = count_arm_reg_list(&operands);
                    count.saturating_mul(-4)
                } else if mnemonic == "pop" || mnemonic == "pop.w" {
                    let count = count_arm_reg_list(&operands);
                    count.saturating_mul(4)
                } else if mnemonic == "sub" && operands.starts_with("sp, sp,") {
                    operands
                        .split(',')
                        .nth(2)
                        .and_then(parse_signed_hex_or_dec)
                        .map(|v| (v as i32).saturating_neg())
                        .unwrap_or(0)
                } else if mnemonic == "add" && operands.starts_with("sp, sp,") {
                    operands
                        .split(',')
                        .nth(2)
                        .and_then(parse_signed_hex_or_dec)
                        .map(|v| v as i32)
                        .unwrap_or(0)
                } else {
                    0
                };

                let immediate = operands
                    .split(|c: char| c == ',' || c == '[' || c == ']')
                    .find_map(|p| {
                        let t = p.trim();
                        if t.starts_with('#') {
                            parse_signed_hex_or_dec(t)
                        } else {
                            None
                        }
                    });

                let comment = if branch_target.is_some() {
                    None
                } else {
                    resolved_target_name.clone()
                };

                out.push(Instruction {
                    va,
                    bytes: raw,
                    mnemonic,
                    operands,
                    kind,
                    branch_target,
                    mem_ref,
                    mem_operand,
                    comment,
                    stack_delta,
                    regs_read: Vec::new(),
                    regs_written: Vec::new(),
                    immediate,
                    is_indirect,
                    resolved_target_name,
                });
                off += insn_len;
            }
            Err(_) => {
                let raw = bytes[off..off + step_min].to_vec();
                let val = if step_min == 4 {
                    u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
                } else {
                    u32::from(u16::from_le_bytes([raw[0], raw[1]]))
                };
                out.push(Instruction {
                    va,
                    bytes: raw,
                    mnemonic: if step_min == 4 { ".word" } else { ".hword" }.to_string(),
                    operands: format!("0x{:x}", val),
                    kind: InsnKind::Invalid,
                    branch_target: None,
                    mem_ref: None,
                    mem_operand: None,
                    comment: None,
                    stack_delta: 0,
                    regs_read: Vec::new(),
                    regs_written: Vec::new(),
                    immediate: Some(i64::from(val)),
                    is_indirect: false,
                    resolved_target_name: None,
                });
                off += step_min;
            }
        }
    }

    out
}

fn arm32_mem_size_bytes(mnemonic: &str) -> u8 {
    let base = mnemonic
        .trim_end_matches(".w")
        .trim_end_matches(".n");
    if base.starts_with("ldm")
        || base.starts_with("stm")
        || base.starts_with("push")
        || base.starts_with("pop")
    {
        return 4;
    }
    let Some(rest) = base.strip_prefix("ldr").or_else(|| base.strip_prefix("str")) else {
        return 4;
    };
    let rest = rest.strip_prefix("ex").unwrap_or(rest);
    const CONDS: &[&str] = &[
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le", "al",
    ];
    let classify = |s: &str| -> Option<u8> {
        match s {
            "b" | "bt" | "sb" | "sbt" => Some(1),
            "h" | "ht" | "sh" | "sht" => Some(2),
            "d" => Some(8),
            "" | "t" => Some(4),
            _ => None,
        }
    };
    if let Some(sz) = classify(rest) {
        return sz;
    }
    // UAL form: size suffix precedes condition code (e.g. `ldrbeq`, `ldrhhi`, `ldrsheq`, `ldrhi`)
    for cond in CONDS {
        if let Some(prefix) = rest.strip_suffix(cond) {
            if let Some(sz) = classify(prefix) {
                return sz;
            }
        }
    }
    // Pre-UAL form: condition code precedes size suffix (e.g. `ldreqb`, `ldrneb`, `strgth`)
    for cond in CONDS {
        if let Some(suffix) = rest.strip_prefix(cond) {
            if let Some(sz) = classify(suffix) {
                return sz;
            }
        }
    }
    4
}

fn parse_arm_reg_num(tok: &str) -> Option<u32> {
    let t = tok.trim();
    match t {
        "sb" => Some(9),
        "sl" => Some(10),
        "fp" => Some(11),
        "ip" => Some(12),
        "sp" => Some(13),
        "lr" => Some(14),
        "pc" => Some(15),
        _ => {
            if let Some(num) = t.strip_prefix('r') {
                let n = num.parse::<u32>().ok()?;
                (n <= 15).then_some(n)
            } else if let Some(num) = t.strip_prefix('a') {
                let n = num.parse::<u32>().ok()?;
                (1..=4).contains(&n).then_some(n - 1)
            } else if let Some(num) = t.strip_prefix('v') {
                let n = num.parse::<u32>().ok()?;
                (1..=8).contains(&n).then_some(n + 3)
            } else {
                None
            }
        }
    }
}

fn count_arm_reg_list(operands: &str) -> i32 {
    let inner = match (operands.find('{'), operands.rfind('}')) {
        (Some(lb), Some(rb)) if rb > lb => &operands[lb + 1..rb],
        _ => operands,
    };
    let mut count = 0i32;
    for part in inner.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((lo_s, hi_s)) = tok.split_once('-') {
            if let (Some(lo), Some(hi)) = (parse_arm_reg_num(lo_s), parse_arm_reg_num(hi_s)) {
                if hi >= lo {
                    count = count.saturating_add((hi - lo + 1) as i32);
                    continue;
                }
            }
        }
        count = count.saturating_add(1);
    }
    count
}
