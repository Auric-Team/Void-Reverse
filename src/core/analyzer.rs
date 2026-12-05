use crate::core::disasm::disassemble_range;
use crate::core::types::{
    AnalysisLogEntry, AnalysisProgress, AnalysisResult, AnalysisStage, AobMatch, Architecture,
    BasicBlock, BinaryFormat, BinaryImage, CfgEdge, CfgGraph, EdgeKind, FunctionInfo,
    FunctionSource, InsnKind, Instruction, StringEncoding, StringEntry, XrefEntry, XrefKind,
};
use anyhow::{bail, Result};
use crossbeam_channel::Sender;
use gimli::{BaseAddresses, CieOrFde, EhFrame, LittleEndian, UnwindSection};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Arc;
use std::time::Instant;

fn send_progress(
    tx: Option<&Sender<AnalysisProgress>>,
    stage: AnalysisStage,
    percent: f32,
    message: impl Into<String>,
    functions_found: usize,
    strings_found: usize,
    xrefs_found: usize,
) {
    if let Some(tx) = tx {
        let _ = tx.send(AnalysisProgress {
            stage,
            percent,
            message: message.into(),
            functions_found,
            strings_found,
            xrefs_found,
        });
    }
}

pub fn analyze_binary(
    image: Arc<BinaryImage>,
    progress_tx: Option<&Sender<AnalysisProgress>>,
) -> Result<AnalysisResult> {
    let start = Instant::now();
    let mut logs = Vec::new();
    let mut log = |level: &str, msg: String| {
        logs.push(AnalysisLogEntry {
            timestamp_ms: start.elapsed().as_millis() as u64,
            level: level.to_string(),
            message: msg,
        });
    };

    log(
        "INFO",
        format!(
            "Loaded {} ({}, {}, {} bytes)",
            image.file_name,
            image.format.display_name(),
            image.arch.display_name(),
            image.file_size
        ),
    );

    send_progress(
        progress_tx,
        AnalysisStage::Functions,
        0.10,
        "Discovering function boundaries (.eh_frame / .pdata / exports / PLT)...",
        0,
        0,
        0,
    );

    let mut func_map: FxHashMap<u64, (u64, String, bool, bool, FunctionSource)> =
        FxHashMap::default();

    // 1. Named symbols & exports (only seed functions in executable sections)
    let mut sym_name_by_va: FxHashMap<u64, String> = FxHashMap::default();
    for exp in &image.exports {
        if exp.va != 0 {
            sym_name_by_va.insert(exp.va, exp.name.clone());
            if image.section_at_va(exp.va).is_some_and(|s| s.executable) {
                func_map.insert(
                    exp.va,
                    (exp.size, exp.name.clone(), true, false, FunctionSource::Export),
                );
            }
        }
    }
    for sym in &image.symbols {
        if sym.va != 0 && sym.kind != crate::core::types::SymbolKind::Import {
            sym_name_by_va
                .entry(sym.va)
                .or_insert_with(|| sym.name.clone());
            if !matches!(
                sym.kind,
                crate::core::types::SymbolKind::Object
                    | crate::core::types::SymbolKind::Tls
                    | crate::core::types::SymbolKind::Section
            ) && image.section_at_va(sym.va).is_some_and(|s| s.executable)
            {
                func_map.entry(sym.va).or_insert_with(|| {
                    (
                        sym.size,
                        sym.name.clone(),
                        false,
                        false,
                        FunctionSource::Symbol,
                    )
                });
            }
        }
    }

    // 2. PLT stubs
    for stub in &image.plt_stubs {
        let name = format!(".{}", stub.name);
        sym_name_by_va
            .entry(stub.stub_va)
            .or_insert_with(|| name.clone());
        func_map.insert(
            stub.stub_va,
            (16, name, false, true, FunctionSource::Plt),
        );
    }

    // 3. .eh_frame FDEs
    let eh_fdes = extract_eh_frame_fdes(&image);
    let eh_count = eh_fdes.len();
    for (va, size) in eh_fdes {
        func_map
            .entry(va)
            .and_modify(|e| {
                if e.0 == 0 {
                    e.0 = size;
                }
            })
            .or_insert_with(|| {
                let name = sym_name_by_va
                    .get(&va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:X}", va));
                (size, name, false, false, FunctionSource::EhFrame)
            });
    }
    if eh_count > 0 {
        log("INFO", format!("Parsed {eh_count} FDEs from .eh_frame"));
    }

    // 4. PE .pdata RUNTIME_FUNCTION
    let pdata_funcs = extract_pe_pdata(&image);
    let pdata_count = pdata_funcs.len();
    if !pdata_funcs.is_empty() {
        log(
            "INFO",
            format!("Parsed {} entries from .pdata", pdata_funcs.len()),
        );
    }
    for (va, size) in pdata_funcs {
        func_map
            .entry(va)
            .and_modify(|e| {
                if e.0 == 0 {
                    e.0 = size;
                }
            })
            .or_insert_with(|| {
                let name = sym_name_by_va
                    .get(&va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:X}", va));
                (size, name, false, false, FunctionSource::Pdata)
            });
    }

    // 5. .init_array / .fini_array / entry point
    for &va in image.init_array.iter().chain(image.fini_array.iter()) {
        if va != 0 && image.section_at_va(va).is_some_and(|s| s.executable) {
            func_map.entry(va).or_insert_with(|| {
                (0, format!("sub_{:X}", va), false, false, FunctionSource::InitFini)
            });
        }
    }
    if image.entry_point != 0
        && image
            .section_at_va(image.entry_point)
            .is_some_and(|s| s.executable)
    {
        func_map.entry(image.entry_point).or_insert_with(|| {
            (
                0,
                "_start".to_string(),
                true,
                false,
                FunctionSource::Export,
            )
        });
    }

    // 6. Prologue + direct CALL target scan fallback if no unwind table or few functions
    if func_map.len() < 16 || (eh_count == 0 && pdata_count == 0 && func_map.len() < 64) {
        let prologues = scan_prologues(&image);
        if !prologues.is_empty() {
            log(
                "INFO",
                format!("Prologue/call scan discovered {} candidate functions", prologues.len()),
            );
        }
        for va in prologues {
            func_map.entry(va).or_insert_with(|| {
                (
                    0,
                    format!("sub_{:X}", va),
                    false,
                    false,
                    FunctionSource::PrologueScan,
                )
            });
        }
    }

    // Normalize sizes and fill .text gap blocks
    let mut raw_funcs: Vec<(u64, u64, String, bool, bool, FunctionSource)> = func_map
        .into_iter()
        .map(|(va, (sz, name, is_exp, is_plt, src))| (va, sz, name, is_exp, is_plt, src))
        .collect();
    raw_funcs.sort_by_key(|f| f.0);

    for i in 0..raw_funcs.len() {
        let va = raw_funcs[i].0;
        let sec_end = image
            .section_at_va(va)
            .map(|s| s.va + s.size)
            .unwrap_or(va);
        let next_va = raw_funcs.get(i + 1).map(|n| n.0).unwrap_or(sec_end);
        let max_end = sec_end.min(next_va);
        if raw_funcs[i].1 == 0 || va + raw_funcs[i].1 > max_end {
            raw_funcs[i].1 = max_end.saturating_sub(va).min(0x40000);
        }
    }

    // Detect uncovered .text gaps >= 16 bytes (non-zero, non-padding)
    if let Some(text_sec) = image.sections.iter().find(|s| s.name == ".text") {
        let mut cursor = text_sec.va;
        let text_end = text_sec.va + text_sec.size;
        let mut gap_funcs = Vec::new();
        for &(va, sz, _, _, _, _) in &raw_funcs {
            if va >= text_end {
                break;
            }
            if va > cursor && (va - cursor) >= 16 {
                if let Some(bytes) = image.read_bytes(cursor, (va - cursor).min(32) as usize) {
                    if bytes.iter().any(|&b| b != 0 && b != 0xcc && b != 0x90) {
                        gap_funcs.push((
                            cursor,
                            va - cursor,
                            format!("sub_{:X}", cursor),
                            false,
                            false,
                            FunctionSource::GapBlock,
                        ));
                    }
                }
            }
            if va + sz > cursor {
                cursor = va + sz;
            }
        }
        if !gap_funcs.is_empty() {
            raw_funcs.extend(gap_funcs);
            raw_funcs.sort_by_key(|f| f.0);
        }
    }

    let total_funcs = raw_funcs.len();
    send_progress(
        progress_tx,
        AnalysisStage::Strings,
        0.28,
        format!("Extracting strings across data sections ({total_funcs} functions queued)..."),
        total_funcs,
        0,
        0,
    );

    // Stage 2: Parallel string extraction
    let mut strings = extract_strings_parallel(&image);
    let mut string_by_va: FxHashMap<u64, usize> = FxHashMap::default();
    string_by_va.reserve(strings.len());
    for (idx, s) in strings.iter().enumerate() {
        string_by_va.insert(s.va, idx);
    }
    log("INFO", format!("Extracted {} strings", strings.len()));

    send_progress(
        progress_tx,
        AnalysisStage::Disassembling,
        0.45,
        format!("Disassembling {total_funcs} functions & building CFGs across all CPU cores..."),
        total_funcs,
        strings.len(),
        0,
    );

    // Stage 3: Parallel Disassembly + CFG + Per-Function Xrefs
    struct FuncWorkOutput {
        info: FunctionInfo,
        insns: Vec<Instruction>,
        cfg: CfgGraph,
        xrefs: Vec<XrefEntry>,
    }

    let sym_map_ref = &sym_name_by_va;
    let str_map_ref = &string_by_va;
    let strings_ref = &strings;
    let image_ref = &image;

    let work_outputs: Vec<FuncWorkOutput> = raw_funcs
        .par_iter()
        .map(|(va, size, name, is_export, is_import_stub, source)| {
            let capped_sz = (*size).min(0x40000) as usize;
            let mut insns = if let Some(bytes) = image_ref.read_bytes(*va, capped_sz) {
                disassemble_range(&image_ref.arch, bytes, *va, Some(sym_map_ref))
            } else {
                Vec::new()
            };

            let mut xrefs = Vec::new();
            let mut callees = Vec::new();
            let mut string_refs = Vec::new();
            let mut callee_set = FxHashSet::default();
            let mut str_set = FxHashSet::default();

            // AArch64 ADRP + ADD/LDR tracking per register (x0..x30)
            let mut adrp_pages: [Option<(u64, u64)>; 32] = [None; 32];

            for insn in &mut insns {
                if let Some(target) = insn.branch_target {
                    let kind = match insn.kind {
                        InsnKind::Call => {
                            if callee_set.insert(target) {
                                callees.push(target);
                            }
                            XrefKind::Call
                        }
                        InsnKind::CondBranch => XrefKind::CondJump,
                        _ => XrefKind::Jump,
                    };
                    xrefs.push(XrefEntry {
                        from_va: insn.va,
                        from_func_va: Some(*va),
                        to_va: target,
                        kind,
                        insn_text: format!("{} {}", insn.mnemonic, insn.operands),
                    });
                }

                // Resolve x86/x86_64 RIP-relative memory refs
                if image_ref.arch != Architecture::AArch64 {
                    if let Some(mref) = insn.mem_ref {
                        if let Some(&s_idx) = str_map_ref.get(&mref) {
                            let s_val = &strings_ref[s_idx].value;
                            let preview: String = s_val.chars().take(48).collect();
                            insn.comment = Some(format!("\"{}\"", preview.replace('\n', "\\n")));
                            if str_set.insert(mref) {
                                string_refs.push(mref);
                            }
                            xrefs.push(XrefEntry {
                                from_va: insn.va,
                                from_func_va: Some(*va),
                                to_va: mref,
                                kind: XrefKind::StringRef,
                                insn_text: format!("{} {}", insn.mnemonic, insn.operands),
                            });
                        } else {
                            xrefs.push(XrefEntry {
                                from_va: insn.va,
                                from_func_va: Some(*va),
                                to_va: mref,
                                kind: XrefKind::AddressLoad,
                                insn_text: format!("{} {}", insn.mnemonic, insn.operands),
                            });
                        }
                    }
                } else {
                    // AArch64 ADRP + ADD/LDR pair resolution
                    if insn.mnemonic == "adrp" {
                        if let (Some(reg), Some(page)) =
                            (parse_a64_first_reg(&insn.operands), insn.mem_ref)
                        {
                            adrp_pages[reg] = Some((insn.va, page));
                        }
                    } else if insn.mnemonic == "adr" {
                        if let Some(target) = insn.mem_ref {
                            if let Some(&s_idx) = str_map_ref.get(&target) {
                                let preview: String =
                                    strings_ref[s_idx].value.chars().take(48).collect();
                                insn.comment =
                                    Some(format!("\"{}\"", preview.replace('\n', "\\n")));
                                if str_set.insert(target) {
                                    string_refs.push(target);
                                }
                                xrefs.push(XrefEntry {
                                    from_va: insn.va,
                                    from_func_va: Some(*va),
                                    to_va: target,
                                    kind: XrefKind::StringRef,
                                    insn_text: format!("{} {}", insn.mnemonic, insn.operands),
                                });
                            }
                        }
                    } else if insn.mnemonic == "add" {
                        if let Some((dst, src, imm)) = parse_a64_add_imm(&insn.operands) {
                            if let Some((adrp_va, page)) = adrp_pages[src] {
                                if insn.va.saturating_sub(adrp_va) <= 32 {
                                    let target = page.wrapping_add(imm);
                                    insn.mem_ref = Some(target);
                                    if let Some(&s_idx) = str_map_ref.get(&target) {
                                        let preview: String =
                                            strings_ref[s_idx].value.chars().take(48).collect();
                                        insn.comment = Some(format!(
                                            "\"{}\"",
                                            preview.replace('\n', "\\n")
                                        ));
                                        if str_set.insert(target) {
                                            string_refs.push(target);
                                        }
                                        xrefs.push(XrefEntry {
                                            from_va: insn.va,
                                            from_func_va: Some(*va),
                                            to_va: target,
                                            kind: XrefKind::StringRef,
                                            insn_text: format!(
                                                "{} {}",
                                                insn.mnemonic, insn.operands
                                            ),
                                        });
                                    } else {
                                        xrefs.push(XrefEntry {
                                            from_va: insn.va,
                                            from_func_va: Some(*va),
                                            to_va: target,
                                            kind: XrefKind::AddressLoad,
                                            insn_text: format!(
                                                "{} {}",
                                                insn.mnemonic, insn.operands
                                            ),
                                        });
                                    }
                                }
                            }
                            if dst != src {
                                adrp_pages[dst] = None;
                            }
                        }
                    } else if insn.mnemonic.starts_with("ldr") {
                        if let Some((base, imm)) = parse_a64_ldr_imm(&insn.operands) {
                            if let Some((adrp_va, page)) = adrp_pages[base] {
                                if insn.va.saturating_sub(adrp_va) <= 32 {
                                    let target = page.wrapping_add_signed(imm);
                                    insn.mem_ref = Some(target);
                                    xrefs.push(XrefEntry {
                                        from_va: insn.va,
                                        from_func_va: Some(*va),
                                        to_va: target,
                                        kind: XrefKind::DataRead,
                                        insn_text: format!(
                                            "{} {}",
                                            insn.mnemonic, insn.operands
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            }

            let cfg = build_cfg(*va, *size, &insns);
            let info = FunctionInfo {
                va: *va,
                end_va: *va + *size,
                size: *size,
                name: name.clone(),
                is_export: *is_export,
                is_import_stub: *is_import_stub,
                source: *source,
                insn_count: insns.len(),
                block_count: cfg.blocks.len(),
                cyclomatic_complexity: cfg.cyclomatic_complexity,
                callers: Vec::new(),
                callees,
                string_refs,
            };

            FuncWorkOutput {
                info,
                insns,
                cfg,
                xrefs,
            }
        })
        .collect();

    send_progress(
        progress_tx,
        AnalysisStage::Xrefs,
        0.85,
        "Indexing cross-references and call graph...",
        total_funcs,
        strings.len(),
        0,
    );

    let mut functions = Vec::with_capacity(work_outputs.len());
    let mut func_index_by_va = FxHashMap::default();
    func_index_by_va.reserve(work_outputs.len());
    let mut cfgs = FxHashMap::default();
    cfgs.reserve(work_outputs.len());
    let mut disasm_by_func = FxHashMap::default();
    disasm_by_func.reserve(work_outputs.len());
    let mut xrefs_to: FxHashMap<u64, Vec<XrefEntry>> = FxHashMap::default();
    let mut xrefs_from: FxHashMap<u64, Vec<XrefEntry>> = FxHashMap::default();
    let mut total_xrefs = 0usize;

    for (idx, out) in work_outputs.into_iter().enumerate() {
        let va = out.info.va;
        func_index_by_va.insert(va, idx);
        functions.push(out.info);
        cfgs.insert(va, out.cfg);
        disasm_by_func.insert(va, out.insns);
        for xr in out.xrefs {
            total_xrefs += 1;
            if xr.kind == XrefKind::StringRef {
                if let Some(&s_idx) = string_by_va.get(&xr.to_va) {
                    strings[s_idx].xref_count += 1;
                }
            }
            xrefs_to.entry(xr.to_va).or_default().push(xr.clone());
            xrefs_from.entry(xr.from_va).or_default().push(xr);
        }
    }

    // Populate callers from callees
    let mut caller_edges: Vec<(u64, u64)> = Vec::new();
    for f in &functions {
        for &callee in &f.callees {
            caller_edges.push((callee, f.va));
        }
    }
    for (callee, caller) in caller_edges {
        if let Some(&idx) = func_index_by_va.get(&callee) {
            if !functions[idx].callers.contains(&caller) {
                functions[idx].callers.push(caller);
            }
        }
    }

    let elapsed_ms = start.elapsed().as_millis() as u64;
    log(
        "INFO",
        format!(
            "Analysis complete in {} ms: {} functions, {} strings, {} xrefs",
            elapsed_ms,
            functions.len(),
            strings.len(),
            total_xrefs
        ),
    );

    send_progress(
        progress_tx,
        AnalysisStage::Done,
        1.0,
        format!(
            "Done in {} ms ({} functions, {} strings, {} xrefs)",
            elapsed_ms,
            functions.len(),
            strings.len(),
            total_xrefs
        ),
        functions.len(),
        strings.len(),
        total_xrefs,
    );

    Ok(AnalysisResult {
        image,
        functions,
        func_index_by_va,
        cfgs,
        disasm_by_func,
        xrefs_to,
        xrefs_from,
        strings,
        string_by_va,
        analysis_time_ms: elapsed_ms,
        logs,
    })
}

fn build_cfg(func_va: u64, func_size: u64, insns: &[Instruction]) -> CfgGraph {
    if insns.is_empty() {
        return CfgGraph {
            function_va: func_va,
            blocks: Vec::new(),
            cyclomatic_complexity: 1,
        };
    }

    let func_end = func_va.saturating_add(func_size);
    let mut leaders = FxHashSet::default();
    leaders.insert(insns[0].va);

    for (i, insn) in insns.iter().enumerate() {
        match insn.kind {
            InsnKind::Branch | InsnKind::CondBranch => {
                if let Some(t) = insn.branch_target {
                    if t >= func_va && t < func_end {
                        leaders.insert(t);
                    }
                }
                if let Some(next) = insns.get(i + 1) {
                    leaders.insert(next.va);
                }
            }
            InsnKind::Return => {
                if let Some(next) = insns.get(i + 1) {
                    leaders.insert(next.va);
                }
            }
            _ => {}
        }
    }

    let mut blocks: Vec<BasicBlock> = Vec::new();
    let mut block_by_start: FxHashMap<u64, usize> = FxHashMap::default();
    let mut cur_insns: Vec<Instruction> = Vec::new();

    for insn in insns {
        if !cur_insns.is_empty() && leaders.contains(&insn.va) {
            if let (Some(first), Some(last)) = (cur_insns.first(), cur_insns.last()) {
                let id = blocks.len();
                let start_va = first.va;
                let end_va = last.va.saturating_add(last.bytes.len() as u64);
                block_by_start.insert(start_va, id);
                blocks.push(BasicBlock {
                    id,
                    start_va,
                    end_va,
                    insns: std::mem::take(&mut cur_insns),
                    succs: Vec::new(),
                    preds: Vec::new(),
                });
            }
        }
        cur_insns.push(insn.clone());
    }
    if let (Some(first), Some(last)) = (cur_insns.first(), cur_insns.last()) {
        let id = blocks.len();
        let start_va = first.va;
        let end_va = last.va.saturating_add(last.bytes.len() as u64);
        block_by_start.insert(start_va, id);
        blocks.push(BasicBlock {
            id,
            start_va,
            end_va,
            insns: cur_insns,
            succs: Vec::new(),
            preds: Vec::new(),
        });
    }

    let mut edge_count = 0usize;
    let num_blocks = blocks.len();
    let mut pending_preds: Vec<(usize, usize)> = Vec::new();

    for i in 0..num_blocks {
        let Some(last) = blocks[i].insns.last().cloned() else {
            continue;
        };
        match last.kind {
            InsnKind::Return => {}
            InsnKind::Branch => {
                if let Some(t) = last.branch_target {
                    if let Some(&to_id) = block_by_start.get(&t) {
                        blocks[i].succs.push(CfgEdge {
                            from_block: i,
                            to_block: to_id,
                            to_va: t,
                            kind: EdgeKind::Unconditional,
                        });
                        pending_preds.push((to_id, i));
                        edge_count += 1;
                    }
                }
            }
            InsnKind::CondBranch => {
                if let Some(t) = last.branch_target {
                    if let Some(&to_id) = block_by_start.get(&t) {
                        blocks[i].succs.push(CfgEdge {
                            from_block: i,
                            to_block: to_id,
                            to_va: t,
                            kind: EdgeKind::TrueBranch,
                        });
                        pending_preds.push((to_id, i));
                        edge_count += 1;
                    }
                }
                if i + 1 < num_blocks {
                    let next_va = blocks[i + 1].start_va;
                    blocks[i].succs.push(CfgEdge {
                        from_block: i,
                        to_block: i + 1,
                        to_va: next_va,
                        kind: EdgeKind::FalseBranch,
                    });
                    pending_preds.push((i + 1, i));
                    edge_count += 1;
                }
            }
            _ => {
                if i + 1 < num_blocks {
                    let next_va = blocks[i + 1].start_va;
                    blocks[i].succs.push(CfgEdge {
                        from_block: i,
                        to_block: i + 1,
                        to_va: next_va,
                        kind: EdgeKind::Fallthrough,
                    });
                    pending_preds.push((i + 1, i));
                    edge_count += 1;
                }
            }
        }
    }

    for (to_id, from_id) in pending_preds {
        if !blocks[to_id].preds.contains(&from_id) {
            blocks[to_id].preds.push(from_id);
        }
    }

    let cc = edge_count
        .saturating_sub(num_blocks)
        .saturating_add(2)
        .max(1);

    CfgGraph {
        function_va: func_va,
        blocks,
        cyclomatic_complexity: cc,
    }
}

fn extract_eh_frame_fdes(image: &BinaryImage) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Some(eh_sec) = image.sections.iter().find(|s| s.name == ".eh_frame") else {
        return out;
    };
    let Some(eh_bytes) = image.read_bytes(eh_sec.va, eh_sec.file_size as usize) else {
        return out;
    };

    let mut bases = BaseAddresses::default().set_eh_frame(eh_sec.va);
    if let Some(text) = image.sections.iter().find(|s| s.name == ".text") {
        bases = bases.set_text(text.va);
    }

    let eh_frame = EhFrame::new(eh_bytes, LittleEndian);
    let mut entries = eh_frame.entries(&bases);
    while let Ok(Some(entry)) = entries.next() {
        if let CieOrFde::Fde(partial) = entry {
            if let Ok(fde) = partial.parse(|_, _, offset| eh_frame.cie_from_offset(&bases, offset))
            {
                let start = fde.initial_address();
                let len = fde.len();
                if start != 0 && len > 0 {
                    out.push((start, len));
                }
            }
        }
    }
    out
}

fn extract_pe_pdata(image: &BinaryImage) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if image.format != BinaryFormat::Pe64 {
        return out;
    }
    let Some(pdata) = image.sections.iter().find(|s| s.name == ".pdata") else {
        return out;
    };
    let Some(bytes) = image.read_bytes(pdata.va, pdata.file_size as usize) else {
        return out;
    };
    for chunk in bytes.chunks_exact(12) {
        let begin_rva = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let end_rva = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        if begin_rva != 0 && end_rva > begin_rva {
            let va = image.image_base + u64::from(begin_rva);
            let size = u64::from(end_rva - begin_rva);
            out.push((va, size));
        }
    }
    out
}

fn scan_prologues(image: &BinaryImage) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(text) = image.sections.iter().find(|s| s.name == ".text") else {
        return out;
    };
    let Some(bytes) = image.read_bytes(text.va, text.file_size as usize) else {
        return out;
    };
    let text_end = text.va.saturating_add(text.size);
    match image.arch {
        Architecture::AArch64 => {
            for (i, w) in bytes.chunks_exact(4).enumerate() {
                let insn = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                // STP x29, x30, [sp, #-imm]! -> 0xA9BF7BFD / 0xA9B_7BFD family
                if (insn & 0xFFC0_7FFF) == 0xA980_7BFD {
                    out.push(text.va.saturating_add((i as u64) * 4));
                }
            }
        }
        Architecture::X86_64 => {
            for i in 0..bytes.len().saturating_sub(4) {
                // push rbp; mov rbp, rsp (55 48 89 E5 or 55 48 8B EC)
                if bytes[i] == 0x55
                    && bytes[i + 1] == 0x48
                    && ((bytes[i + 2] == 0x89 && bytes[i + 3] == 0xE5)
                        || (bytes[i + 2] == 0x8B && bytes[i + 3] == 0xEC))
                {
                    out.push(text.va.saturating_add(i as u64));
                }
            }
        }
        Architecture::X86 => {
            let mut seen = FxHashSet::default();
            for i in 0..bytes.len().saturating_sub(5) {
                // MSVC hotpatch: mov edi, edi; push ebp; mov ebp, esp (8B FF 55 8B EC)
                if bytes[i] == 0x8B
                    && bytes[i + 1] == 0xFF
                    && bytes[i + 2] == 0x55
                    && bytes[i + 3] == 0x8B
                    && bytes[i + 4] == 0xEC
                {
                    let va = text.va.saturating_add(i as u64);
                    if seen.insert(va) {
                        out.push(va);
                    }
                    continue;
                }
                // Standard: push ebp; mov ebp, esp (55 8B EC or 55 89 E5)
                if bytes[i] == 0x55
                    && ((bytes[i + 1] == 0x8B && bytes[i + 2] == 0xEC)
                        || (bytes[i + 1] == 0x89 && bytes[i + 2] == 0xE5))
                {
                    let is_hotpatch_tail = i >= 2 && bytes[i - 2] == 0x8B && bytes[i - 1] == 0xFF;
                    if !is_hotpatch_tail {
                        let va = text.va.saturating_add(i as u64);
                        if seen.insert(va) {
                            out.push(va);
                        }
                    }
                }
            }
            // Seed decoded direct CALL targets inside .text for stripped PE32 binaries
            let insns = disassemble_range(&Architecture::X86, bytes, text.va, None);
            for insn in insns {
                if insn.kind == InsnKind::Call {
                    if let Some(target) = insn.branch_target {
                        if target >= text.va && target < text_end && seen.insert(target) {
                            out.push(target);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

fn extract_strings_parallel(image: &BinaryImage) -> Vec<StringEntry> {
    let data_sections: Vec<_> = image
        .sections
        .iter()
        .filter(|s| {
            s.file_size > 0
                && !s.executable
                && (s.name.contains("rodata")
                    || s.name.contains("rdata")
                    || s.name.contains("data")
                    || s.name.contains("cstring"))
        })
        .collect();

    let mut results: Vec<StringEntry> = data_sections
        .par_iter()
        .flat_map(|sec| {
            let off = match usize::try_from(sec.file_offset) {
                Ok(v) => v,
                Err(_) => return Vec::new(),
            };
            let fsz = match usize::try_from(sec.file_size) {
                Ok(v) => v,
                Err(_) => return Vec::new(),
            };
            let end = off.saturating_add(fsz).min(image.data.len());
            if off >= end {
                return Vec::new();
            }
            let Some(slice) = image.data.get(off..end) else {
                return Vec::new();
            };
            let mut found = Vec::new();
            let mut i = 0usize;
            while i < slice.len() {
                let start = i;
                while i < slice.len()
                    && (slice[i] == b'\t'
                        || slice[i] == b'\n'
                        || slice[i] == b'\r'
                        || (0x20..=0x7e).contains(&slice[i]))
                {
                    i += 1;
                }
                let len = i - start;
                if len >= 4 && i < slice.len() && slice[i] == 0 {
                    if let Ok(s) = std::str::from_utf8(&slice[start..i]) {
                        found.push(StringEntry {
                            va: sec.va + start as u64,
                            value: s.to_string(),
                            encoding: StringEncoding::Ascii,
                            section: sec.name.clone(),
                            xref_count: 0,
                        });
                    }
                }
                i += 1;
            }
            // UTF-16LE scan
            let mut j = 0usize;
            while j + 1 < slice.len() {
                let start = j;
                let mut chars = Vec::new();
                while j + 1 < slice.len() {
                    let lo = slice[j];
                    let hi = slice[j + 1];
                    if hi == 0 && (0x20..=0x7e).contains(&lo) {
                        chars.push(lo);
                        j += 2;
                    } else {
                        break;
                    }
                }
                if chars.len() >= 4 && j + 1 < slice.len() && slice[j] == 0 && slice[j + 1] == 0 {
                    if let Ok(s) = String::from_utf8(chars) {
                        found.push(StringEntry {
                            va: sec.va + start as u64,
                            value: s,
                            encoding: StringEncoding::Utf16Le,
                            section: sec.name.clone(),
                            xref_count: 0,
                        });
                    }
                }
                j += 2;
            }
            found
        })
        .collect();

    results.sort_by_key(|s| s.va);
    results.dedup_by_key(|s| s.va);
    results
}

fn parse_a64_reg(tok: &str) -> Option<usize> {
    let t = tok.trim().trim_end_matches(',').trim();
    if let Some(rest) = t.strip_prefix('x').or_else(|| t.strip_prefix('w')) {
        if let Ok(idx) = rest.parse::<usize>() {
            if idx < 31 {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_a64_first_reg(operands: &str) -> Option<usize> {
    operands.split(',').next().and_then(parse_a64_reg)
}

fn parse_a64_imm(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_start_matches('#').trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn parse_a64_add_imm(operands: &str) -> Option<(usize, usize, u64)> {
    let parts: Vec<&str> = operands.split(',').collect();
    if parts.len() < 3 {
        return None;
    }
    let dst = parse_a64_reg(parts[0])?;
    let src = parse_a64_reg(parts[1])?;
    let imm = parse_a64_imm(parts[2])?;
    Some((dst, src, imm))
}

fn parse_a64_ldr_imm(operands: &str) -> Option<(usize, i64)> {
    let bracket_start = operands.find('[')?;
    let bracket_end = operands[bracket_start..].find(']')? + bracket_start;
    let inner = &operands[bracket_start + 1..bracket_end];
    let mut parts = inner.split(',');
    let base = parse_a64_reg(parts.next()?)?;
    let imm = if let Some(off_tok) = parts.next() {
        let t = off_tok.trim().trim_start_matches('#').trim();
        if let Some(neg) = t.strip_prefix('-') {
            -(parse_a64_imm(neg)? as i64)
        } else {
            parse_a64_imm(t)? as i64
        }
    } else {
        0
    };
    Some((base, imm))
}

pub fn parse_aob_pattern(pattern: &str) -> Result<Vec<Option<u8>>> {
    let mut bytes = Vec::new();
    for tok in pattern.split_whitespace() {
        if tok == "?" || tok == "??" {
            bytes.push(None);
        } else {
            let b = u8::from_str_radix(tok, 16)
                .map_err(|_| anyhow::anyhow!("invalid AOB hex token: '{tok}'"))?;
            bytes.push(Some(b));
        }
    }
    if bytes.is_empty() {
        bail!("empty AOB pattern");
    }
    Ok(bytes)
}

pub fn scan_aob(
    image: &BinaryImage,
    analysis: Option<&AnalysisResult>,
    pattern: &str,
) -> Result<Vec<AobMatch>> {
    let pat = parse_aob_pattern(pattern)?;
    let plen = pat.len();
    let data = &image.data;
    if data.len() < plen {
        return Ok(Vec::new());
    }

    let chunk_size = 256 * 1024;
    let num_chunks = data.len().div_ceil(chunk_size);

    let mut matches: Vec<AobMatch> = (0..num_chunks)
        .into_par_iter()
        .flat_map(|c_idx| {
            let start = c_idx * chunk_size;
            let end = ((c_idx + 1) * chunk_size + plen - 1).min(data.len());
            let limit = ((c_idx + 1) * chunk_size).min(data.len().saturating_sub(plen - 1));
            let mut local = Vec::new();
            let first = pat[0];
            for pos in start..limit {
                let Some(window) = data.get(pos..pos + plen) else {
                    break;
                };
                if let Some(b0) = first {
                    if window[0] != b0 {
                        continue;
                    }
                }
                let mut ok = true;
                for (k, &p) in pat.iter().enumerate().skip(1) {
                    if let Some(b) = p {
                        if window[k] != b {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && pos + plen <= end {
                    let va = image.offset_to_va(pos).unwrap_or(pos as u64);
                    let section = image
                        .section_at_offset(pos)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "<raw>".to_string());
                    let function_va = analysis
                        .and_then(|a| a.function_at(va))
                        .map(|f| f.va);
                    local.push(AobMatch {
                        va,
                        file_offset: pos,
                        section,
                        function_va,
                        matched_bytes: window.to_vec(),
                    });
                }
            }
            local
        })
        .collect();

    matches.sort_by_key(|m| m.file_offset);
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::loader::{load_binary, shannon_entropy};
    use crate::core::project::apply_patches;
    use crate::core::types::BytePatch;
    use std::path::Path;

    #[test]
    fn test_aob_pattern_parse() {
        let pat = parse_aob_pattern("FD 7B ?? A9 ? 01").unwrap();
        assert_eq!(
            pat,
            vec![Some(0xFD), Some(0x7B), None, Some(0xA9), None, Some(0x01)]
        );
        assert!(parse_aob_pattern("").is_err());
        assert!(parse_aob_pattern("ZZ").is_err());
    }

    #[test]
    fn test_shannon_entropy() {
        let zeros = vec![0u8; 1024];
        assert!(shannon_entropy(&zeros) < 0.001);
        let uniform: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 0.01);
    }

    #[test]
    fn test_disasm_aarch64_and_x86_64() {
        // AArch64: stp x29, x30, [sp, #-16]!; mov x29, sp; ret
        let a64 = [0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6];
        let insns = disassemble_range(&Architecture::AArch64, &a64, 0x1000, None);
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[2].kind, InsnKind::Return);

        // x86_64: push rbp; mov rbp, rsp; ret
        let x64 = [0x55, 0x48, 0x89, 0xe5, 0xc3];
        let xinsns = disassemble_range(&Architecture::X86_64, &x64, 0x140001000, None);
        assert_eq!(xinsns.len(), 3);
        assert_eq!(xinsns[2].kind, InsnKind::Return);
    }

    #[test]
    fn test_libanogs_full_analysis_and_aob() {
        let p = Path::new(r"C:\Users\Abhi\Coding\projects\lib\libanogs.so");
        if !p.exists() {
            return;
        }
        let img = Arc::new(load_binary(p).expect("load libanogs.so"));
        assert_eq!(img.format, BinaryFormat::Elf64);
        assert_eq!(img.arch, Architecture::AArch64);
        assert!(img.exports.len() >= 20);
        assert!(!img.plt_stubs.is_empty());

        let res = analyze_binary(img.clone(), None).expect("analyze libanogs.so");
        println!(
            "libanogs.so: {} funcs, {} strings, {} xrefs_to in {} ms",
            res.functions.len(),
            res.strings.len(),
            res.xrefs_to.len(),
            res.analysis_time_ms
        );
        assert!(res.functions.len() >= 17000, "got {} funcs", res.functions.len());
        assert!(res.strings.len() >= 2000, "got {} strings", res.strings.len());
        assert!(!res.xrefs_to.is_empty());

        let matches = scan_aob(&img, Some(&res), "FD 7B ?? A9").expect("aob scan");
        assert!(!matches.is_empty());

        let patched = apply_patches(
            &img,
            &[BytePatch {
                va: res.functions[0].va,
                original: vec![0; 4],
                patched: vec![0x1f, 0x20, 0x03, 0xd5],
                note: Some("nop".into()),
            }],
        )
        .expect("apply_patches");
        assert_eq!(patched.len(), img.data.len());
    }

    #[test]
    fn test_pe32_syswow64_notepad_prologues() {
        let p = Path::new(r"C:\Windows\SysWOW64\notepad.exe");
        if !p.exists() {
            return;
        }
        let img = Arc::new(load_binary(p).expect("load SysWOW64 notepad.exe"));
        assert_eq!(img.format, BinaryFormat::Pe32);
        assert_eq!(img.arch, Architecture::X86);
        let res = analyze_binary(img, None).expect("analyze SysWOW64 notepad.exe");
        println!(
            "SysWOW64 notepad.exe: {} funcs, {} strings, {} xrefs_to in {} ms",
            res.functions.len(),
            res.strings.len(),
            res.xrefs_to.len(),
            res.analysis_time_ms
        );
        assert!(res.functions.len() >= 100, "got only {} funcs", res.functions.len());
    }
}

