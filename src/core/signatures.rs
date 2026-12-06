use crate::core::analyzer::scan_aob;
use crate::core::types::{
    AnalysisResult, Architecture, BinaryImage, FunctionInfo, FunctionSignatureMatch,
    GeneratedSignature, InsnKind, Instruction,
};
use anyhow::{bail, Result};
use rustc_hash::FxHashMap;

/// Generates a unique IDA/SigMaker-style byte signature starting at `target_va`,
/// automatically wildcarding relocation-sensitive immediates and PC-relative displacements.
pub fn generate_signature(
    image: &BinaryImage,
    analysis: &AnalysisResult,
    target_va: u64,
    max_bytes: usize,
) -> Result<GeneratedSignature> {
    let max_bytes = max_bytes.clamp(8, 128);
    let insns: Vec<Instruction> = if let Some(f) = analysis.function_at(target_va) {
        if let Some(list) = analysis.disasm_by_func.get(&f.va) {
            list.iter()
                .filter(|i| i.va >= target_va)
                .cloned()
                .collect()
        } else {
            Vec::new()
        }
    } else if let Some(raw) = image.read_bytes(target_va, max_bytes) {
        crate::core::disasm::disassemble_range(&image.arch, raw, target_va, None)
    } else {
        Vec::new()
    };

    if insns.is_empty() {
        bail!("no instructions available at VA 0x{:x}", target_va);
    }

    let mut pattern_tokens: Vec<String> = Vec::new();
    let mut mask_chars: Vec<char> = Vec::new();
    let mut total_bytes = 0usize;
    let mut last_match_count = 0usize;

    for insn in &insns {
        if insn.bytes.is_empty() {
            continue;
        }
        if total_bytes + insn.bytes.len() > max_bytes && total_bytes >= 8 {
            break;
        }
        let wild = wildcard_mask_for_insn(&image.arch, insn);
        for (idx, &b) in insn.bytes.iter().enumerate() {
            if wild.get(idx).copied().unwrap_or(false) {
                pattern_tokens.push("??".to_string());
                mask_chars.push('?');
            } else {
                pattern_tokens.push(format!("{:02X}", b));
                mask_chars.push('x');
            }
        }
        total_bytes += insn.bytes.len();

        // Test uniqueness once we have at least 8 bytes (and at least 4 non-wildcard bytes)
        let concrete_count = mask_chars.iter().filter(|&&c| c == 'x').count();
        if total_bytes >= 8 && concrete_count >= 4 {
            let pat = pattern_tokens.join(" ");
            let matches = scan_aob(image, None, &pat)?;
            last_match_count = matches.len();
            if last_match_count <= 1 {
                return Ok(GeneratedSignature {
                    va: target_va,
                    pattern: pat,
                    mask: mask_chars.into_iter().collect(),
                    byte_len: total_bytes,
                    match_count: last_match_count,
                    is_unique: last_match_count == 1,
                });
            }
        }
    }

    let pat = pattern_tokens.join(" ");
    if last_match_count == 0 && !pat.is_empty() {
        if let Ok(matches) = scan_aob(image, None, &pat) {
            last_match_count = matches.len();
        }
    }
    Ok(GeneratedSignature {
        va: target_va,
        pattern: pat,
        mask: mask_chars.into_iter().collect(),
        byte_len: total_bytes,
        match_count: last_match_count,
        is_unique: last_match_count == 1,
    })
}

fn wildcard_mask_for_insn(arch: &Architecture, insn: &Instruction) -> Vec<bool> {
    let n = insn.bytes.len();
    let mut wild = vec![false; n];
    match arch {
        Architecture::AArch64 if n == 4 => {
            let mn = insn.mnemonic.as_str();
            // Wildcard PC-relative branch / call / ADRP / ADR / LDR literal offsets
            if matches!(
                insn.kind,
                InsnKind::Call | InsnKind::Branch | InsnKind::CondBranch
            ) && insn.branch_target.is_some()
            {
                // Keep top opcode byte (little-endian byte 3), wildcard lower 3 bytes
                wild[0] = true;
                wild[1] = true;
                wild[2] = true;
            } else if matches!(mn, "adrp" | "adr") || (mn.starts_with("ldr") && insn.mem_ref.is_some())
            {
                wild[0] = true;
                wild[1] = true;
                wild[2] = true;
            }
        }
        Architecture::Arm32 if n == 4 => {
            if matches!(
                insn.kind,
                InsnKind::Call | InsnKind::Branch | InsnKind::CondBranch
            ) && insn.branch_target.is_some()
            {
                wild[0] = true;
                wild[1] = true;
                wild[2] = true;
            }
        }
        Architecture::X86_64 | Architecture::X86 => {
            // Use iced_x86 ConstantOffsets so `cmp [rip+disp32], imm8` / `mov [rip+disp32], imm32`
            // wildcard ONLY the relocation-sensitive displacement bytes, not the trailing immediate!
            let bitness = if matches!(arch, Architecture::X86_64) {
                64
            } else {
                32
            };
            let mut decoder = iced_x86::Decoder::with_ip(
                bitness,
                &insn.bytes,
                insn.va,
                iced_x86::DecoderOptions::NONE,
            );
            let mut x86_insn = iced_x86::Instruction::default();
            decoder.decode_out(&mut x86_insn);
            if !x86_insn.is_invalid() && x86_insn.len() == n {
                let co = decoder.get_constant_offsets(&x86_insn);
                let mark = |wild: &mut [bool], off: usize, sz: usize| {
                    if sz > 0 && off < wild.len() {
                        let end = off.saturating_add(sz).min(wild.len());
                        for slot in &mut wild[off..end] {
                            *slot = true;
                        }
                    }
                };
                let wildcard_disp = co.has_displacement()
                    && (insn.mem_ref.is_some()
                        || x86_insn.is_ip_rel_memory_operand()
                        || insn.mem_operand.as_ref().is_some_and(|m| {
                            m.disp.unsigned_abs() > 0x1000 && co.displacement_size() >= 4
                        }));
                if wildcard_disp {
                    mark(&mut wild, co.displacement_offset(), co.displacement_size());
                }
                if insn.branch_target.is_some() && co.has_immediate() {
                    mark(&mut wild, co.immediate_offset(), co.immediate_size());
                }
                if insn.branch_target.is_some() && co.has_immediate2() {
                    mark(&mut wild, co.immediate_offset2(), co.immediate_size2());
                }
            } else if (insn.branch_target.is_some() || insn.mem_ref.is_some()) && n >= 5 {
                for slot in &mut wild[n - 4..n] {
                    *slot = true;
                }
            } else if insn.branch_target.is_some() && n == 2 {
                wild[1] = true;
            }
        }
        _ => {}
    }
    wild
}

struct FlirtPattern {
    library: &'static str,
    name: &'static str,
    arch: &'static str,
    pattern: &'static [Option<u8>],
    confidence: f32,
}

const FLIRT_PATTERNS: &[FlirtPattern] = &[
    // MSVC x64 __security_check_cookie: cmp rcx, [rip+...]; jne ...; rol rcx, 16; test cx, cx; jne ...; ret
    FlirtPattern {
        library: "msvcrt",
        name: "__security_check_cookie",
        arch: "x64",
        pattern: &[
            Some(0x48),
            Some(0x3B),
            Some(0x0D),
            None,
            None,
            None,
            None,
            Some(0x75),
            None,
            Some(0x48),
            Some(0xC1),
            Some(0xC1),
            Some(0x10),
        ],
        confidence: 0.98,
    },
    // MSVC x64 _alloca_probe / __chkstk: sub rsp, 0x10; mov [rsp], r10; mov [rsp+8], r11
    FlirtPattern {
        library: "msvcrt",
        name: "__chkstk",
        arch: "x64",
        pattern: &[
            Some(0x48),
            Some(0x83),
            Some(0xEC),
            Some(0x10),
            Some(0x4C),
            Some(0x89),
            Some(0x14),
            Some(0x24),
            Some(0x4C),
            Some(0x89),
            Some(0x5C),
            Some(0x24),
            Some(0x08),
        ],
        confidence: 0.96,
    },
    // MSVC x86 __SEH_prolog4
    FlirtPattern {
        library: "msvcrt",
        name: "__SEH_prolog4",
        arch: "x86",
        pattern: &[
            Some(0x68),
            None,
            None,
            None,
            None,
            Some(0x64),
            Some(0xFF),
            Some(0x35),
            Some(0x00),
            Some(0x00),
            Some(0x00),
            Some(0x00),
            Some(0x8B),
            Some(0x44),
            Some(0x24),
            Some(0x08),
        ],
        confidence: 0.97,
    },
    // MSVC x86 __security_check_cookie: cmp ecx, ds:___security_cookie; jne ...; rep ret
    FlirtPattern {
        library: "msvcrt",
        name: "@__security_check_cookie@4",
        arch: "x86",
        pattern: &[
            Some(0x3B),
            Some(0x0D),
            None,
            None,
            None,
            None,
            Some(0x75),
            None,
            Some(0xF3),
            Some(0xC3),
        ],
        confidence: 0.96,
    },
    // x64 GCC/Clang pure-return nullsub / empty stub patterns are handled separately;
    // x64 memset/rep stosb idiom: mov rdi, rcx; mov al, dl; mov rcx, r8; rep stosb
    FlirtPattern {
        library: "crt",
        name: "crt_memset_rep",
        arch: "x64",
        pattern: &[Some(0x48), Some(0x8B), Some(0xF9), Some(0x88), Some(0xD0), Some(0xF3), Some(0xAA)],
        confidence: 0.90,
    },
    // AArch64 __stack_chk_fail thunk / abort wrapper or PAC ret stub
    FlirtPattern {
        library: "libc",
        name: "a64_nullsub",
        arch: "a64",
        pattern: &[Some(0xC0), Some(0x03), Some(0x5F), Some(0xD6)],
        confidence: 0.95,
    },
    // AArch64 return 0 stub: mov x0, #0; ret  (e0 03 1f aa / 00 00 80 d2 / 00 00 80 52 + c0 03 5f d6)
    FlirtPattern {
        library: "crt",
        name: "ret_zero",
        arch: "a64",
        pattern: &[
            Some(0x00),
            Some(0x00),
            Some(0x80),
            Some(0x52),
            Some(0xC0),
            Some(0x03),
            Some(0x5F),
            Some(0xD6),
        ],
        confidence: 0.92,
    },
    // x86/x64 return 0 stub: xor eax, eax; ret (31 c0 c3 / 33 c0 c3)
    FlirtPattern {
        library: "crt",
        name: "ret_zero",
        arch: "x64",
        pattern: &[Some(0x31), Some(0xC0), Some(0xC3)],
        confidence: 0.90,
    },
    FlirtPattern {
        library: "crt",
        name: "ret_zero",
        arch: "x86",
        pattern: &[Some(0x33), Some(0xC0), Some(0xC3)],
        confidence: 0.90,
    },
];

/// FLIRT-style prologue/library signature recognizer across unnamed functions.
pub fn match_library_functions(
    image: &BinaryImage,
    functions: &[FunctionInfo],
    disasm_by_func: &FxHashMap<u64, Vec<Instruction>>,
) -> Vec<FunctionSignatureMatch> {
    let arch_tag = match image.arch {
        Architecture::X86_64 => "x64",
        Architecture::X86 => "x86",
        Architecture::AArch64 => "a64",
        Architecture::Arm32 => "arm",
        Architecture::Unknown(_) => return Vec::new(),
    };

    let active_patterns: Vec<&FlirtPattern> = FLIRT_PATTERNS
        .iter()
        .filter(|p| p.arch == arch_tag)
        .collect();
    if active_patterns.is_empty() {
        return Vec::new();
    }

    let mut matches = Vec::new();
    for f in functions {
        if !f.name.starts_with("sub_") || f.is_export || f.is_import_stub {
            continue;
        }
        let Some(bytes) = image.read_bytes(f.va, f.size.min(32) as usize) else {
            continue;
        };
        for pat in &active_patterns {
            // For tiny stubs (`nullsub`, `ret_zero`), require exact function byte length match
            let is_tiny = pat.pattern.len() <= 8;
            if is_tiny && f.size as usize != pat.pattern.len() {
                continue;
            }
            if bytes.len() < pat.pattern.len() {
                continue;
            }
            let matched = pat
                .pattern
                .iter()
                .enumerate()
                .all(|(i, p)| p.is_none_or(|b| bytes[i] == b));
            if matched {
                matches.push(FunctionSignatureMatch {
                    va: f.va,
                    library: pat.library.to_string(),
                    matched_name: pat.name.to_string(),
                    confidence: pat.confidence,
                });
                break;
            }
        }

        // Also detect trivial 1-insn `ret` nullsubs across x86/x64
        if matches.last().is_none_or(|m| m.va != f.va) {
            if let Some(insns) = disasm_by_func.get(&f.va) {
                if insns.len() == 1 && insns[0].kind == InsnKind::Return {
                    matches.push(FunctionSignatureMatch {
                        va: f.va,
                        library: "crt".to_string(),
                        matched_name: format!("nullsub_{:X}", f.va),
                        confidence: 0.99,
                    });
                }
            }
        }
    }

    matches
}
