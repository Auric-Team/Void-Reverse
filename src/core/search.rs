use crate::core::analyzer::scan_aob;
use crate::core::types::{
    AnalysisResult, BinaryImage, SearchMatch, SearchMatchKind,
};
use anyhow::Result;
use rayon::prelude::*;

pub fn search_aob_matches(
    image: &BinaryImage,
    analysis: Option<&AnalysisResult>,
    pattern: &str,
    max_results: usize,
) -> Result<Vec<SearchMatch>> {
    let raw = scan_aob(image, analysis, pattern)?;
    Ok(raw
        .into_iter()
        .take(max_results)
        .map(|m| {
            let hex: Vec<String> = m.matched_bytes.iter().map(|b| format!("{:02X}", b)).collect();
            SearchMatch {
                va: m.va,
                file_offset: m.file_offset,
                section: m.section,
                function_va: m.function_va,
                kind: SearchMatchKind::Bytes,
                preview: hex.join(" "),
            }
        })
        .collect())
}

/// Searches all disassembled instructions across all functions for an exact immediate constant.
pub fn search_immediate(
    analysis: &AnalysisResult,
    target_value: i64,
    max_results: usize,
) -> Vec<SearchMatch> {
    let target_u64 = target_value as u64;
    let hex_lo = format!("0x{:x}", target_u64);
    let hex_hi = format!("0x{:X}", target_u64);
    let dec = target_value.to_string();

    let mut matches: Vec<SearchMatch> = analysis
        .functions
        .par_iter()
        .flat_map(|f| {
            let Some(insns) = analysis.disasm_by_func.get(&f.va) else {
                return Vec::new();
            };
            let mut local = Vec::new();
            for insn in insns {
                let mut token_match = false;
                for raw_tok in insn
                    .operands
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                {
                    if raw_tok.is_empty() {
                        continue;
                    }
                    if raw_tok.eq_ignore_ascii_case(&hex_lo)
                        || raw_tok == hex_hi
                        || (target_value.unsigned_abs() >= 10 && raw_tok == dec)
                    {
                        token_match = true;
                        break;
                    }
                }
                let hit = insn.immediate == Some(target_value)
                    || insn.immediate.is_some_and(|v| v as u64 == target_u64)
                    || insn
                        .mem_operand
                        .as_ref()
                        .is_some_and(|m| m.disp == target_value)
                    || token_match;
                if hit {
                    let off = analysis.image.va_to_offset(insn.va).unwrap_or(0);
                    let sec = analysis
                        .image
                        .section_at_va(insn.va)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| ".text".into());
                    local.push(SearchMatch {
                        va: insn.va,
                        file_offset: off,
                        section: sec,
                        function_va: Some(f.va),
                        kind: SearchMatchKind::Immediate,
                        preview: format!("{} {}", insn.mnemonic, insn.operands),
                    });
                }
            }
            local
        })
        .collect();

    matches.sort_by_key(|m| m.va);
    matches.truncate(max_results);
    matches
}

/// Searches extracted strings AND raw binary ASCII + UTF-16LE buffers for a text substring.
pub fn search_text(
    image: &BinaryImage,
    analysis: Option<&AnalysisResult>,
    query: &str,
    case_sensitive: bool,
    max_results: usize,
) -> Vec<SearchMatch> {
    if query.is_empty() {
        return Vec::new();
    }
    let needle = if case_sensitive {
        query.to_string()
    } else {
        query.to_ascii_lowercase()
    };

    let mut results = Vec::new();
    // Key by `(is_mapped, addr_or_offset)` so unmapped file offsets never collide with mapped VAs
    let mut seen_keys: rustc_hash::FxHashSet<(bool, u64)> = rustc_hash::FxHashSet::default();

    // 1. Search extracted strings first (fast, includes exact VA + section)
    if let Some(a) = analysis {
        for s in &a.strings {
            let matched = if case_sensitive {
                s.value.contains(&needle)
            } else {
                s.value.to_lowercase().contains(&query.to_lowercase())
            };
            if matched && seen_keys.insert((true, s.va)) {
                results.push(SearchMatch {
                    va: s.va,
                    file_offset: image.va_to_offset(s.va).unwrap_or(0),
                    section: s.section.clone(),
                    function_va: a.function_at(s.va).map(|f| f.va),
                    kind: SearchMatchKind::Text,
                    preview: format!("[{}] \"{}\"", s.encoding.label(), s.value.chars().take(80).collect::<String>()),
                });
                if results.len() >= max_results {
                    return results;
                }
            }
        }
    }

    // 2. Fallback raw UTF-8/ASCII & UTF-16LE byte search across image data
    let nbytes = needle.as_bytes();
    let data = &image.data;
    if nbytes.len() <= data.len() {
        for pos in 0..=data.len() - nbytes.len() {
            if results.len() >= max_results {
                break;
            }
            let ok = if case_sensitive {
                &data[pos..pos + nbytes.len()] == nbytes
            } else {
                data[pos..pos + nbytes.len()]
                    .iter()
                    .zip(nbytes.iter())
                    .all(|(a, b)| a.to_ascii_lowercase() == *b)
            };
            if ok {
                let mapped_va = image.offset_to_va(pos);
                let dedup_key = match mapped_va {
                    Some(mva) => (true, mva),
                    None => (false, pos as u64),
                };
                if seen_keys.insert(dedup_key) {
                    let va = mapped_va.unwrap_or(0);
                    let preview_end = (pos + 64).min(data.len());
                    let preview: String = data[pos..preview_end]
                        .iter()
                        .take_while(|&&b| b != 0 && (0x20..=0x7e).contains(&b))
                        .map(|&b| b as char)
                        .collect();
                    results.push(SearchMatch {
                        va,
                        file_offset: pos,
                        section: image
                            .section_at_offset(pos)
                            .map(|s| s.name.clone())
                            .unwrap_or_else(|| "<raw>".into()),
                        function_va: mapped_va
                            .and_then(|mva| analysis.and_then(|a| a.function_at(mva)))
                            .map(|f| f.va),
                        kind: SearchMatchKind::Text,
                        preview: format!("[RAW] \"{}\"", preview),
                    });
                }
            }
        }
    }

    // UTF-16LE raw scan supporting full Unicode (including BMP non-ASCII & surrogate pairs)
    let utf16_units: Vec<u16> = if case_sensitive {
        query.encode_utf16().collect()
    } else {
        query.to_lowercase().encode_utf16().collect()
    };
    let utf16_len = utf16_units.len().saturating_mul(2);
    if utf16_len > 0 && utf16_len <= data.len() && results.len() < max_results {
        let fold_u16 = |cu: u16| -> u16 {
            if cu <= 0x7F {
                u16::from((cu as u8).to_ascii_lowercase())
            } else if let Some(ch) = char::from_u32(u32::from(cu)) {
                let mut lower = ch.to_lowercase();
                match (lower.next(), lower.next()) {
                    (Some(lch), None) if (lch as u32) <= 0xFFFF => lch as u16,
                    _ => cu,
                }
            } else {
                cu
            }
        };
        for pos in 0..=data.len() - utf16_len {
            if results.len() >= max_results {
                break;
            }
            let mut ok = true;
            for (k, &expected) in utf16_units.iter().enumerate() {
                let actual = u16::from_le_bytes([data[pos + k * 2], data[pos + k * 2 + 1]]);
                let cmp = if case_sensitive {
                    actual
                } else {
                    fold_u16(actual)
                };
                if cmp != expected {
                    ok = false;
                    break;
                }
            }
            if ok {
                let mapped_va = image.offset_to_va(pos);
                let dedup_key = match mapped_va {
                    Some(mva) => (true, mva),
                    None => (false, pos as u64),
                };
                if seen_keys.insert(dedup_key) {
                    let va = mapped_va.unwrap_or(0);
                    results.push(SearchMatch {
                        va,
                        file_offset: pos,
                        section: image
                            .section_at_offset(pos)
                            .map(|s| s.name.clone())
                            .unwrap_or_else(|| "<raw>".into()),
                        function_va: mapped_va
                            .and_then(|mva| analysis.and_then(|a| a.function_at(mva)))
                            .map(|f| f.va),
                        kind: SearchMatchKind::Text,
                        preview: format!("[UTF-16LE] \"{}\"", query),
                    });
                }
            }
        }
    }

    results.sort_by_key(|m| (m.va, m.file_offset));
    results
}

/// Searches decoded instructions by mnemonic/operand text (supports space-separated tokens & `*` wildcard).
pub fn search_instructions(
    analysis: &AnalysisResult,
    query: &str,
    max_results: usize,
) -> Vec<SearchMatch> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = q.split('*').filter(|p| !p.is_empty()).collect();

    let mut matches: Vec<SearchMatch> = analysis
        .functions
        .par_iter()
        .flat_map(|f| {
            let Some(insns) = analysis.disasm_by_func.get(&f.va) else {
                return Vec::new();
            };
            let mut local = Vec::new();
            for insn in insns {
                let full = if insn.operands.is_empty() {
                    insn.mnemonic.to_ascii_lowercase()
                } else {
                    format!(
                        "{} {}",
                        insn.mnemonic.to_ascii_lowercase(),
                        insn.operands.to_ascii_lowercase()
                    )
                };
                let ok = if q.contains('*') {
                    let mut cursor = 0usize;
                    let mut all_found = true;
                    for p in &parts {
                        if let Some(rel) = full[cursor..].find(p) {
                            cursor += rel + p.len();
                        } else {
                            all_found = false;
                            break;
                        }
                    }
                    all_found
                } else {
                    full.contains(&q)
                };
                if ok {
                    let off = analysis.image.va_to_offset(insn.va).unwrap_or(0);
                    let sec = analysis
                        .image
                        .section_at_va(insn.va)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| ".text".into());
                    let comment = insn
                        .comment
                        .as_deref()
                        .map(|c| format!(" ; {c}"))
                        .unwrap_or_default();
                    local.push(SearchMatch {
                        va: insn.va,
                        file_offset: off,
                        section: sec,
                        function_va: Some(f.va),
                        kind: SearchMatchKind::Instruction,
                        preview: format!("{} {}{}", insn.mnemonic, insn.operands, comment),
                    });
                }
            }
            local
        })
        .collect();

    matches.sort_by_key(|m| m.va);
    matches.truncate(max_results);
    matches
}
