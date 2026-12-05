use crate::core::types::{Architecture, InsnKind, Instruction, MemOperand};
use iced_x86::{
    Decoder as X86Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter,
    Instruction as X86Insn, Mnemonic, OpKind,
};
use rustc_hash::FxHashMap;
use yaxpeax_arch::{Arch, Decoder, U8Reader};
use yaxpeax_arm::armv7::{ARMv7, InstDecoder as Arm32Decoder};
use yaxpeax_arm::armv8::a64::{
    InstDecoder as A64Decoder, Instruction as A64Insn, Opcode as A64Op, Operand as A64Operand,
    ARMv8,
};

pub fn disassemble_range(
    arch: &Architecture,
    bytes: &[u8],
    base_va: u64,
    symbol_map: Option<&FxHashMap<u64, String>>,
) -> Vec<Instruction> {
    match arch {
        Architecture::AArch64 => disasm_aarch64(bytes, base_va, symbol_map),
        Architecture::X86_64 => disasm_x86(bytes, base_va, 64, symbol_map),
        Architecture::X86 => disasm_x86(bytes, base_va, 32, symbol_map),
        Architecture::Arm32 => disasm_arm32(bytes, base_va),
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
        | A64Op::ADRP => InsnKind::Arithmetic,
        _ => InsnKind::Normal,
    }
}

fn extract_a64_mem_operand(insn: &A64Insn) -> Option<MemOperand> {
    for op in &insn.operands {
        match *op {
            A64Operand::RegPreIndex(base, off, _) => {
                return Some(MemOperand {
                    base: Some(a64_reg_name(base, true, true)),
                    index: None,
                    scale: 1,
                    disp: i64::from(off),
                    size_bytes: 8,
                });
            }
            A64Operand::RegPostIndex(base, off) => {
                return Some(MemOperand {
                    base: Some(a64_reg_name(base, true, true)),
                    index: None,
                    scale: 1,
                    disp: i64::from(off),
                    size_bytes: 8,
                });
            }
            A64Operand::RegRegOffset(base, idx, _, _, shift) => {
                return Some(MemOperand {
                    base: Some(a64_reg_name(base, true, true)),
                    index: Some(a64_reg_name(idx, true, false)),
                    scale: 1i64 << shift,
                    disp: 0,
                    size_bytes: 8,
                });
            }
            _ => {}
        }
    }
    None
}

fn disasm_aarch64(
    bytes: &[u8],
    base_va: u64,
    symbol_map: Option<&FxHashMap<u64, String>>,
) -> Vec<Instruction> {
    let decoder = <ARMv8 as Arch>::Decoder::default();
    let _ = &decoder;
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
                let (mnemonic, operands) = match text.split_once(' ') {
                    Some((m, rest)) => (m.to_string(), rest.trim().to_string()),
                    None => (text, String::new()),
                };
                let kind = if mnemonic == "nop" { InsnKind::Nop } else { kind };

                let target_for_comment = branch_target.or(mem_ref);
                let comment = target_for_comment.and_then(|t| {
                    if let Some(sym) = symbol_map.and_then(|m| m.get(&t)) {
                        Some(format!("0x{:x} ({sym})", t))
                    } else {
                        Some(format!("0x{:x}", t))
                    }
                });

                out.push(Instruction {
                    va,
                    bytes: slice.to_vec(),
                    mnemonic,
                    operands,
                    kind,
                    branch_target,
                    mem_ref,
                    mem_operand: extract_a64_mem_operand(&insn),
                    comment,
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
                });
            }
        }
        off += 4;
    }

    out
}

fn disasm_x86(
    bytes: &[u8],
    base_va: u64,
    bitness: u32,
    symbol_map: Option<&FxHashMap<u64, String>>,
) -> Vec<Instruction> {
    let mut decoder = X86Decoder::with_ip(bitness, bytes, base_va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_space_after_operand_separator(true);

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
            });
            continue;
        }

        formatted.clear();
        formatter.format(&insn, &mut formatted);
        let (mnemonic, operands) = match formatted.split_once(' ') {
            Some((m, rest)) => (m.to_string(), rest.trim().to_string()),
            None => (formatted.clone(), String::new()),
        };

        let (kind, branch_target) = match insn.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                let t = if insn.op0_kind() == OpKind::NearBranch64
                    || insn.op0_kind() == OpKind::NearBranch32
                    || insn.op0_kind() == OpKind::NearBranch16
                {
                    Some(insn.near_branch_target())
                } else {
                    None
                };
                (InsnKind::Call, t)
            }
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                let t = if insn.op0_kind() == OpKind::NearBranch64
                    || insn.op0_kind() == OpKind::NearBranch32
                    || insn.op0_kind() == OpKind::NearBranch16
                {
                    Some(insn.near_branch_target())
                } else {
                    None
                };
                (InsnKind::Branch, t)
            }
            FlowControl::ConditionalBranch => (InsnKind::CondBranch, Some(insn.near_branch_target())),
            FlowControl::Return => (InsnKind::Return, None),
            _ if insn.mnemonic() == Mnemonic::Nop => (InsnKind::Nop, None),
            FlowControl::Interrupt => (InsnKind::System, None),
            _ => (InsnKind::Normal, None),
        };

        let mem_ref = if insn.is_ip_rel_memory_operand() {
            Some(insn.ip_rel_memory_address())
        } else {
            None
        };

        let mem_operand = (0..insn.op_count())
            .find(|&i| insn.op_kind(i) == OpKind::Memory)
            .map(|_| MemOperand {
                base: if insn.memory_base() != iced_x86::Register::None {
                    Some(format!("{:?}", insn.memory_base()).to_lowercase())
                } else {
                    None
                },
                index: if insn.memory_index() != iced_x86::Register::None {
                    Some(format!("{:?}", insn.memory_index()).to_lowercase())
                } else {
                    None
                },
                scale: i64::from(insn.memory_index_scale()),
                disp: insn.memory_displacement64() as i64,
                size_bytes: insn.memory_size().size() as u8,
            });

        let comment = branch_target
            .or(mem_ref)
            .and_then(|t| symbol_map.and_then(|m| m.get(&t)).cloned());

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
        });
    }

    out
}

fn disasm_arm32(bytes: &[u8], base_va: u64) -> Vec<Instruction> {
    let decoder = <ARMv7 as Arch>::Decoder::default();
    let _ = &decoder;
    let decoder = Arm32Decoder::default();
    let mut out = Vec::with_capacity(bytes.len() / 4);
    let mut off = 0usize;

    while off + 4 <= bytes.len() {
        let va = base_va + off as u64;
        let slice = &bytes[off..off + 4];
        let mut reader = U8Reader::new(slice);
        match decoder.decode(&mut reader) {
            Ok(insn) => {
                let text = format!("{insn}");
                let (mnemonic, operands) = match text.split_once(' ') {
                    Some((m, rest)) => (m.to_string(), rest.trim().to_string()),
                    None => (text, String::new()),
                };
                let kind = if mnemonic.starts_with("bl") {
                    InsnKind::Call
                } else if mnemonic == "b" || mnemonic == "bx" {
                    InsnKind::Branch
                } else if mnemonic.starts_with('b') {
                    InsnKind::CondBranch
                } else if mnemonic == "nop" {
                    InsnKind::Nop
                } else {
                    InsnKind::Normal
                };
                out.push(Instruction {
                    va,
                    bytes: slice.to_vec(),
                    mnemonic,
                    operands,
                    kind,
                    branch_target: None,
                    mem_ref: None,
                    mem_operand: None,
                    comment: None,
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
                });
            }
        }
        off += 4;
    }

    out
}
