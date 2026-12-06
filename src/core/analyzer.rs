use crate::core::demangle::demangle_symbol;
use crate::core::disasm::{disassemble_range, disassemble_range_fast};
use crate::core::signatures::match_library_functions;
use crate::core::types::{
    AnalysisLogEntry, AnalysisProgress, AnalysisResult, AnalysisStage, AobMatch, Architecture,
    BasicBlock, BinaryFormat, BinaryImage, BytePatch, CallingConvention, CfgEdge, CfgGraph,
    CfgMetadata, EdgeKind, FunctionInfo, FunctionSource, InsnKind, Instruction, NavBandKind,
    NavBandSegment, StackFrameInfo, StackVar, StringEncoding, StringEntry, SwitchTableInfo,
    SymbolKind, XrefEntry, XrefKind,
};
use crate::core::types_db::TypeDb;
use anyhow::{bail, Result};
use crossbeam_channel::Sender;
use gimli::{BaseAddresses, CieOrFde, EhFrame, RunTimeEndian, UnwindSection};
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

/// Filters compiler-internal local labels (COFF `.l_*`, ELF `.L*`, ARM mapping symbols `$x`/`$d`/`$a`/`$t`)
/// that must NOT split real functions into tiny fragments.
fn is_local_label_symbol(name: &str) -> bool {
    let n = name.trim();
    n.is_empty()
        || n.starts_with(".l_")
        || n.starts_with(".L")
        || n.starts_with("$L")
        || n.starts_with(".refptr.")
        || n.starts_with(".text")
        || n.starts_with(".rdata")
        || n.starts_with(".data")
        || n.starts_with(".bss")
        || n == "$x"
        || n == "$d"
        || n == "$a"
        || n == "$t"
        || n.starts_with("$x.")
        || n.starts_with("$d.")
        || n.starts_with("$a.")
        || n.starts_with("$t.")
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
        "Discovering function boundaries (.eh_frame / .pdata / LC_FUNCTION_STARTS / exports / PLT)...",
        0,
        0,
        0,
    );

    let mut func_map: FxHashMap<u64, (u64, String, bool, bool, FunctionSource)> =
        FxHashMap::default();
    let mut sym_name_by_va: FxHashMap<u64, String> = FxHashMap::default();
    let mut demangled_by_va: FxHashMap<u64, String> = FxHashMap::default();
    let mut got_import_by_va: FxHashMap<u64, String> = FxHashMap::default();

    // 1. Named symbols, exports & imports (IAT/GOT)
    for exp in &image.exports {
        if exp.va != 0 {
            sym_name_by_va.insert(exp.va, exp.name.clone());
            if let Some(ref d) = exp.demangled {
                demangled_by_va.insert(exp.va, d.clone());
            }
            if !is_local_label_symbol(&exp.name)
                && image.section_at_va(exp.va).is_some_and(|s| s.executable)
            {
                func_map.insert(
                    exp.va,
                    (exp.size, exp.name.clone(), true, false, FunctionSource::Export),
                );
            }
        }
    }
    for imp in &image.imports {
        if imp.va != 0 {
            let label = match &imp.library {
                Some(lib) => format!("{lib}!{}", imp.name),
                None => imp.name.clone(),
            };
            sym_name_by_va.entry(imp.va).or_insert_with(|| label.clone());
            got_import_by_va.entry(imp.va).or_insert(label);
            if let Some(ref d) = imp.demangled {
                demangled_by_va.entry(imp.va).or_insert_with(|| d.clone());
            }
        }
    }
    for sym in &image.symbols {
        if sym.va != 0 && sym.kind != SymbolKind::Import {
            if !is_local_label_symbol(&sym.name) {
                sym_name_by_va
                    .entry(sym.va)
                    .or_insert_with(|| sym.name.clone());
                if let Some(ref d) = sym.demangled {
                    demangled_by_va.entry(sym.va).or_insert_with(|| d.clone());
                }
            }
            if !is_local_label_symbol(&sym.name)
                && !matches!(
                    sym.kind,
                    SymbolKind::Object | SymbolKind::Tls | SymbolKind::Section
                )
                && image.section_at_va(sym.va).is_some_and(|s| s.executable)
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

    // 2. PLT stubs & ELF GOT entries
    for stub in &image.plt_stubs {
        let name = format!(".{}", stub.name);
        sym_name_by_va
            .entry(stub.stub_va)
            .or_insert_with(|| name.clone());
        if stub.got_va != 0 {
            got_import_by_va
                .entry(stub.got_va)
                .or_insert_with(|| stub.name.clone());
            sym_name_by_va
                .entry(stub.got_va)
                .or_insert_with(|| format!("__got_{}", stub.name));
        }
        func_map.insert(stub.stub_va, (16, name, false, true, FunctionSource::Plt));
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
    if pdata_count > 0 {
        log("INFO", format!("Parsed {pdata_count} entries from .pdata"));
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

    // 5. Mach-O LC_FUNCTION_STARTS
    let macho_count = image.macho_function_starts.len();
    if macho_count > 0 {
        log(
            "INFO",
            format!("Parsed {macho_count} entries from LC_FUNCTION_STARTS"),
        );
    }
    for &va in &image.macho_function_starts {
        if va != 0 && image.section_at_va(va).is_some_and(|s| s.executable) {
            func_map.entry(va).or_insert_with(|| {
                let name = sym_name_by_va
                    .get(&va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:X}", va));
                (0, name, false, false, FunctionSource::MachOStart)
            });
        }
    }

    // 6. PE TLS callbacks, .init_array / .fini_array, and entry point
    for (idx, &va) in image.tls_callbacks.iter().enumerate() {
        if va != 0 && image.section_at_va(va).is_some_and(|s| s.executable) {
            let name = sym_name_by_va
                .get(&va)
                .cloned()
                .unwrap_or_else(|| format!("TlsCallback_{idx}"));
            func_map
                .entry(va)
                .or_insert((0, name, false, false, FunctionSource::InitFini));
        }
    }
    for &va in image.init_array.iter().chain(image.fini_array.iter()) {
        if va != 0 && image.section_at_va(va).is_some_and(|s| s.executable) {
            func_map.entry(va).or_insert_with(|| {
                let name = sym_name_by_va
                    .get(&va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:X}", va));
                (0, name, false, false, FunctionSource::InitFini)
            });
        }
    }
    if image.entry_point != 0
        && image
            .section_at_va(image.entry_point)
            .is_some_and(|s| s.executable)
    {
        func_map.entry(image.entry_point).or_insert_with(|| {
            let name = sym_name_by_va
                .get(&image.entry_point)
                .cloned()
                .unwrap_or_else(|| "_start".to_string());
            (0, name, true, false, FunctionSource::Export)
        });
    }

    // 7. Prologue + direct CALL target scan whenever unwind tables are absent (e.g. PE32, Raw, stripped ELF/Mach-O)
    let has_unwind = eh_count > 0 || pdata_count > 0 || macho_count > 0;
    if !has_unwind || func_map.len() < 16 {
        let prologues = scan_prologues(&image);
        if !prologues.is_empty() {
            log(
                "INFO",
                format!(
                    "Prologue/call scan discovered {} candidate functions",
                    prologues.len()
                ),
            );
        }
        for va in prologues {
            func_map.entry(va).or_insert_with(|| {
                let name = sym_name_by_va
                    .get(&va)
                    .cloned()
                    .unwrap_or_else(|| format!("sub_{:X}", va));
                (0, name, false, false, FunctionSource::PrologueScan)
            });
        }
    }

    // Normalize sizes and fill uncovered executable gaps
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

    // Detect uncovered .text / __text gaps >= 16 bytes (non-zero, non-padding)
    for text_sec in image
        .sections
        .iter()
        .filter(|s| s.executable && (s.name == ".text" || s.name == "__text" || s.name == "CODE"))
    {
        let mut cursor = text_sec.va;
        let text_end = text_sec.va + text_sec.size;
        let mut gap_funcs = Vec::new();
        for &(va, sz, _, _, _, _) in &raw_funcs {
            if va < text_sec.va {
                continue;
            }
            if va >= text_end {
                break;
            }
            if va > cursor && (va - cursor) >= 16 {
                if let Some(bytes) = image.read_bytes(cursor, (va - cursor).min(32) as usize) {
                    if bytes.iter().any(|&b| b != 0 && b != 0xcc && b != 0x90) {
                        let gap_len = (va - cursor).min(0x40000);
                        gap_funcs.push((
                            cursor,
                            gap_len,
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

    // Ensure every function entry has a name in sym_name_by_va for clean disassembly
    for &(va, _, ref name, _, _, _) in &raw_funcs {
        sym_name_by_va.entry(va).or_insert_with(|| name.clone());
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

    // Stage 2: Parallel multi-encoding string extraction (ASCII, UTF-8, UTF-16LE, UTF-16BE)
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
        format!("Disassembling {total_funcs} functions, CFGs, stack frames & xrefs across all cores..."),
        total_funcs,
        strings.len(),
        0,
    );

    // Stage 3: Parallel Disassembly + CFG + Dominators + Switch Tables + Stack Frame + Xrefs
    struct FuncWorkOutput {
        info: FunctionInfo,
        insns: Vec<Instruction>,
        cfg: CfgGraph,
        cfg_meta: CfgMetadata,
        xrefs: Vec<XrefEntry>,
    }

    let sym_map_ref = &sym_name_by_va;
    let got_map_ref = &got_import_by_va;
    let str_map_ref = &string_by_va;
    let strings_ref = &strings;
    let image_ref = &image;
    let default_cc = image.arch.default_calling_convention(image.format);

    let is_huge_binary = total_funcs > 40_000;
    let mut functions = Vec::with_capacity(total_funcs);
    let mut func_index_by_va = FxHashMap::default();
    func_index_by_va.reserve(total_funcs);
    let mut cfgs = FxHashMap::default();
    cfgs.reserve(total_funcs);
    let mut cfg_meta = FxHashMap::default();
    if !is_huge_binary {
        cfg_meta.reserve(total_funcs);
    }
    let mut switch_tables = FxHashMap::default();
    let mut disasm_by_func = FxHashMap::default();
    disasm_by_func.reserve(total_funcs);
    let mut xrefs_to: FxHashMap<u64, Vec<XrefEntry>> = FxHashMap::default();
    let mut xrefs_from: FxHashMap<u64, Vec<XrefEntry>> = FxHashMap::default();
    let mut total_xrefs = 0usize;
    let mut string_xref_counts = vec![0usize; strings.len()];

    // Process in bounded parallel batches (4,096 functions per batch) to keep peak RAM
    // well-bounded even on 45MB+ IL2CPP binaries with 100k-300k+ functions.
    let batch_size = 4096usize;
    let mut processed = 0usize;
    let mut new_sym_names: Vec<(u64, String, Option<String>)> = Vec::with_capacity(total_funcs);

    for chunk in raw_funcs.chunks(batch_size) {
        let work_outputs: Vec<FuncWorkOutput> = chunk
            .par_iter()
            .map(|(va, size, name, is_export, is_import_stub, source)| {
                let (
                    insns,
                    mut cfg,
                    meta,
                    xrefs,
                    callees,
                    string_refs,
                    stack_frame,
                    cc,
                    is_thunk,
                    thunk_target,
                ) = analyze_single_function(
                    image_ref,
                    *va,
                    *size,
                    default_cc,
                    sym_map_ref,
                    got_map_ref,
                    str_map_ref,
                    strings_ref,
                );

                let effective_size = insns
                    .last()
                    .map(|last| (last.va + last.bytes.len() as u64).saturating_sub(*va))
                    .filter(|&s| s > 0)
                    .unwrap_or(*size);
                cfg.function_va = *va;

                let mut final_name = name.clone();
                if is_thunk && final_name.starts_with("sub_") {
                    if let Some(t) = thunk_target {
                        if let Some(target_sym) =
                            got_map_ref.get(&t).or_else(|| sym_map_ref.get(&t))
                        {
                            final_name = format!("j_{target_sym}");
                        }
                    }
                }
                let demangled_name = demangle_symbol(&final_name);

                let info = FunctionInfo {
                    va: *va,
                    end_va: va.saturating_add(effective_size),
                    size: effective_size,
                    name: final_name,
                    is_export: *is_export,
                    is_import_stub: *is_import_stub,
                    source: *source,
                    insn_count: insns.len(),
                    block_count: cfg.blocks.len(),
                    cyclomatic_complexity: cfg.cyclomatic_complexity,
                    callers: Vec::new(),
                    callees,
                    string_refs,
                    demangled_name,
                    calling_convention: cc,
                    prototype: None,
                    stack_frame,
                    is_thunk,
                    thunk_target,
                    library_match: None,
                };

                FuncWorkOutput {
                    info,
                    insns,
                    cfg,
                    cfg_meta: meta,
                    xrefs,
                }
            })
            .collect();

        for out in work_outputs {
            let idx = functions.len();
            let va = out.info.va;
            func_index_by_va.insert(va, idx);
            new_sym_names.push((va, out.info.name.clone(), out.info.demangled_name.clone()));
            if !out.cfg_meta.switch_tables.is_empty() {
                switch_tables.insert(va, out.cfg_meta.switch_tables.clone());
            }
            functions.push(out.info);
            cfgs.insert(va, out.cfg);
            if !is_huge_binary
                || !out.cfg_meta.loop_headers.is_empty()
                || !out.cfg_meta.switch_tables.is_empty()
                || out.cfg_meta.dominators.len() > 1
            {
                cfg_meta.insert(va, out.cfg_meta);
            }
            disasm_by_func.insert(va, out.insns);
            for xr in out.xrefs {
                total_xrefs += 1;
                if xr.kind == XrefKind::StringRef {
                    if let Some(&s_idx) = string_by_va.get(&xr.to_va) {
                        string_xref_counts[s_idx] += 1;
                    }
                }
                let keep_in_from = !is_huge_binary
                    || !matches!(xr.kind, XrefKind::Jump | XrefKind::CondJump);
                if keep_in_from {
                    xrefs_to.entry(xr.to_va).or_default().push(xr.clone());
                    xrefs_from.entry(xr.from_va).or_default().push(xr);
                } else {
                    xrefs_to.entry(xr.to_va).or_default().push(xr);
                }
            }
        }

        processed += chunk.len();
        let pct = 0.45 + 0.40 * (processed as f32 / total_funcs.max(1) as f32);
        send_progress(
            progress_tx,
            AnalysisStage::Disassembling,
            pct,
            format!("Analyzed {processed}/{total_funcs} functions ({total_xrefs} xrefs)..."),
            total_funcs,
            strings.len(),
            total_xrefs,
        );
    }

    for (i, cnt) in string_xref_counts.into_iter().enumerate() {
        strings[i].xref_count += cnt;
    }

    for (va, name, demangled) in new_sym_names {
        sym_name_by_va.insert(va, name);
        if let Some(d) = demangled {
            demangled_by_va.insert(va, d);
        }
    }

    send_progress(
        progress_tx,
        AnalysisStage::Xrefs,
        0.88,
        "Finalizing call graph, FLIRT signatures & nav band...",
        total_funcs,
        strings.len(),
        total_xrefs,
    );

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

    // FLIRT-style library / compiler stub recognition
    let library_matches = match_library_functions(&image, &functions, &disasm_by_func);
    for lm in &library_matches {
        if let Some(&idx) = func_index_by_va.get(&lm.va) {
            functions[idx].library_match = Some(format!("{}::{}", lm.library, lm.matched_name));
            if functions[idx].name.starts_with("sub_") {
                functions[idx].name = lm.matched_name.clone();
                sym_name_by_va.insert(lm.va, lm.matched_name.clone());
            }
        }
    }
    if !library_matches.is_empty() {
        log(
            "INFO",
            format!("FLIRT matched {} runtime/library functions", library_matches.len()),
        );
    }

    // Build IDA-style binary navigation band
    let nav_band = build_nav_band(&image, &functions, &strings);
    let is_windows_llp64 = matches!(image.format, BinaryFormat::Pe64 | BinaryFormat::Pe32);
    let default_types = TypeDb::with_standard_types_for_target(image.is_64bit, is_windows_llp64);

    let elapsed_ms = start.elapsed().as_millis() as u64;
    log(
        "INFO",
        format!(
            "Analysis complete in {} ms: {} functions, {} strings, {} xrefs, {} switches",
            elapsed_ms,
            functions.len(),
            strings.len(),
            total_xrefs,
            switch_tables.len()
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
        nav_band,
        cfg_meta,
        switch_tables,
        symbol_by_va: sym_name_by_va,
        demangled_by_va,
        library_matches,
        default_types,
    })
}

/// Live re-disassembly & CFG update for functions touched by byte patches.
pub fn reanalyze_after_patches(
    analysis: &mut AnalysisResult,
    patches: &[BytePatch],
) -> Result<Vec<u64>> {
    let patched_img = Arc::new(analysis.image.with_patched_bytes(patches)?);
    let mut touched_funcs: FxHashSet<u64> = FxHashSet::default();
    for p in patches {
        if let Some(f) = analysis.function_at(p.va) {
            touched_funcs.insert(f.va);
        }
    }

    let got_map: FxHashMap<u64, String> = patched_img
        .imports
        .iter()
        .filter(|i| i.va != 0)
        .map(|i| (i.va, i.name.clone()))
        .collect();
    let default_cc = patched_img
        .arch
        .default_calling_convention(patched_img.format);

    let mut updated = Vec::new();
    for func_va in touched_funcs {
        let Some(&idx) = analysis.func_index_by_va.get(&func_va) else {
            continue;
        };
        let size = analysis.functions[idx].size;
        let old_end_va = analysis.functions[idx].end_va;
        let old_callees = std::mem::take(&mut analysis.functions[idx].callees);
        let old_string_refs = std::mem::take(&mut analysis.functions[idx].string_refs);

        // Remove stale caller back-edges from this function
        for old_callee in &old_callees {
            if let Some(&cidx) = analysis.func_index_by_va.get(old_callee) {
                analysis.functions[cidx].callers.retain(|&c| c != func_va);
            }
        }

        // Purge stale outgoing xrefs (from both `xrefs_from` and `xrefs_to`) and adjust string xref counts
        let mut dirty_to_vas: FxHashSet<u64> = FxHashSet::default();
        dirty_to_vas.extend(old_callees.iter().copied());
        dirty_to_vas.extend(old_string_refs.iter().copied());
        if let Some(old_insns) = analysis.disasm_by_func.get(&func_va) {
            for insn in old_insns {
                if let Some(bt) = insn.branch_target {
                    dirty_to_vas.insert(bt);
                }
                if let Some(mr) = insn.mem_ref {
                    dirty_to_vas.insert(mr);
                }
                if let Some(removed_from) = analysis.xrefs_from.remove(&insn.va) {
                    for xr in removed_from {
                        dirty_to_vas.insert(xr.to_va);
                    }
                }
            }
        }
        for to_va in dirty_to_vas {
            let remove_key = if let Some(list) = analysis.xrefs_to.get_mut(&to_va) {
                let mut removed_str_refs = 0usize;
                list.retain(|xr| {
                    let drop_it = xr.from_va >= func_va && xr.from_va < old_end_va;
                    if drop_it && xr.kind == XrefKind::StringRef {
                        removed_str_refs += 1;
                    }
                    !drop_it
                });
                if removed_str_refs > 0 {
                    if let Some(&s_idx) = analysis.string_by_va.get(&to_va) {
                        if let Some(s) = analysis.strings.get_mut(s_idx) {
                            s.xref_count = s.xref_count.saturating_sub(removed_str_refs);
                        }
                    }
                }
                list.is_empty()
            } else {
                false
            };
            if remove_key {
                analysis.xrefs_to.remove(&to_va);
            }
        }

        let (insns, cfg, meta, new_xrefs, callees, string_refs, stack_frame, cc, is_thunk, thunk_target) =
            analyze_single_function(
                &patched_img,
                func_va,
                size,
                default_cc,
                &analysis.symbol_by_va,
                &got_map,
                &analysis.string_by_va,
                &analysis.strings,
            );

        for xr in new_xrefs {
            if xr.kind == XrefKind::StringRef {
                if let Some(&s_idx) = analysis.string_by_va.get(&xr.to_va) {
                    if let Some(s) = analysis.strings.get_mut(s_idx) {
                        s.xref_count = s.xref_count.saturating_add(1);
                    }
                }
            }
            analysis
                .xrefs_to
                .entry(xr.to_va)
                .or_default()
                .push(xr.clone());
            analysis
                .xrefs_from
                .entry(xr.from_va)
                .or_default()
                .push(xr);
        }
        for &callee in &callees {
            if let Some(&cidx) = analysis.func_index_by_va.get(&callee) {
                if !analysis.functions[cidx].callers.contains(&func_va) {
                    analysis.functions[cidx].callers.push(func_va);
                }
            }
        }

        analysis.functions[idx].insn_count = insns.len();
        analysis.functions[idx].block_count = cfg.blocks.len();
        analysis.functions[idx].cyclomatic_complexity = cfg.cyclomatic_complexity;
        analysis.functions[idx].callees = callees;
        analysis.functions[idx].string_refs = string_refs;
        analysis.functions[idx].stack_frame = stack_frame;
        analysis.functions[idx].calling_convention = cc;
        analysis.functions[idx].is_thunk = is_thunk;
        analysis.functions[idx].thunk_target = thunk_target;
        analysis.disasm_by_func.insert(func_va, insns);
        analysis.cfgs.insert(func_va, cfg);
        analysis.cfg_meta.insert(func_va, meta);
        updated.push(func_va);
    }

    analysis.image = patched_img;
    Ok(updated)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn analyze_single_function(
    image: &BinaryImage,
    func_va: u64,
    size: u64,
    default_cc: CallingConvention,
    sym_map: &FxHashMap<u64, String>,
    got_map: &FxHashMap<u64, String>,
    str_map: &FxHashMap<u64, usize>,
    strings: &[StringEntry],
) -> (
    Vec<Instruction>,
    CfgGraph,
    CfgMetadata,
    Vec<XrefEntry>,
    Vec<u64>,
    Vec<u64>,
    StackFrameInfo,
    CallingConvention,
    bool,
    Option<u64>,
) {
    let capped_sz = size.min(0x40000) as usize;
    let mut insns = if let Some(bytes) = image.read_bytes(func_va, capped_sz) {
        disassemble_range_fast(&image.arch, bytes, func_va, Some(sym_map), false)
    } else {
        Vec::new()
    };

    // Trim trailing alignment trap/nop sleds (`int3`, `nop`, `.word 0`) after the final terminator
    trim_trailing_trap_insns(&mut insns);

    let func_end = insns
        .last()
        .map(|l| l.va + l.bytes.len() as u64)
        .unwrap_or(func_va + size);

    let mut xrefs = Vec::new();
    let mut callees = Vec::new();
    let mut string_refs = Vec::new();
    let mut callee_set = FxHashSet::default();
    let mut str_set = FxHashSet::default();

    // Collect intra-function branch targets so AArch64 ADRP state resets at block boundaries
    let mut block_targets = FxHashSet::default();
    for insn in &insns {
        if let Some(t) = insn.branch_target {
            if t >= func_va && t < func_end {
                block_targets.insert(t);
            }
        }
    }

    // AArch64 ADRP + ADD/LDR/STR tracking per register (x0..x30)
    let mut adrp_pages: [Option<(u64, u64)>; 32] = [None; 32];

    for insn in &mut insns {
        if block_targets.contains(&insn.va) {
            adrp_pages = [None; 32];
        }

        if let Some(target) = insn.branch_target {
            let is_external = target < func_va || target >= func_end;
            let kind = match insn.kind {
                InsnKind::Call => {
                    if callee_set.insert(target) {
                        callees.push(target);
                    }
                    XrefKind::Call
                }
                InsnKind::Branch if is_external => {
                    // Tail-call to another function / PLT stub!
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
                from_func_va: Some(func_va),
                to_va: target,
                kind,
                insn_text: format!("{} {}", insn.mnemonic, insn.operands),
            });
        }

        match image.arch {
            Architecture::AArch64 => {
                if insn.kind == InsnKind::Call {
                    // Clear caller-saved registers x0..x18 across calls
                    for slot in adrp_pages.iter_mut().take(19) {
                        *slot = None;
                    }
                }
                if insn.mnemonic == "adrp" {
                    if let (Some(reg), Some(page)) =
                        (parse_a64_first_reg(&insn.operands), insn.mem_ref)
                    {
                        adrp_pages[reg] = Some((insn.va, page));
                    }
                } else if insn.mnemonic == "adr" {
                    if let Some(target) = insn.mem_ref {
                        record_data_or_string_ref(
                            insn,
                            func_va,
                            target,
                            XrefKind::AddressLoad,
                            str_map,
                            strings,
                            got_map,
                            sym_map,
                            &mut str_set,
                            &mut string_refs,
                            &mut xrefs,
                        );
                    }
                    invalidate_a64_written_from_insn(&insn.mnemonic, &insn.operands, &mut adrp_pages);
                } else if insn.mnemonic == "add" {
                    if let Some((dst, src, imm)) = parse_a64_add_imm(&insn.operands) {
                        if let Some((adrp_va, page)) = adrp_pages[src] {
                            if insn.va.saturating_sub(adrp_va) <= 128 {
                                let target = page.wrapping_add(imm);
                                insn.mem_ref = Some(target);
                                record_data_or_string_ref(
                                    insn,
                                    func_va,
                                    target,
                                    XrefKind::AddressLoad,
                                    str_map,
                                    strings,
                                    got_map,
                                    sym_map,
                                    &mut str_set,
                                    &mut string_refs,
                                    &mut xrefs,
                                );
                            }
                        }
                        if dst != src {
                            adrp_pages[dst] = None;
                        }
                    } else {
                        invalidate_a64_written_from_insn(&insn.mnemonic, &insn.operands, &mut adrp_pages);
                    }
                } else if insn.mnemonic.starts_with("ldr") || insn.mnemonic.starts_with("str") {
                    let is_write = insn.mnemonic.starts_with("str");
                    if let Some(lit_target) = insn.mem_ref {
                        // PC-relative literal pool load
                        record_data_or_string_ref(
                            insn,
                            func_va,
                            lit_target,
                            XrefKind::DataRead,
                            str_map,
                            strings,
                            got_map,
                            sym_map,
                            &mut str_set,
                            &mut string_refs,
                            &mut xrefs,
                        );
                    } else if let Some((base, imm)) = parse_a64_ldr_imm(&insn.operands) {
                        if let Some((adrp_va, page)) = adrp_pages[base] {
                            if insn.va.saturating_sub(adrp_va) <= 128 {
                                let target = page.wrapping_add_signed(imm);
                                insn.mem_ref = Some(target);
                                let kind = if is_write {
                                    XrefKind::DataWrite
                                } else {
                                    XrefKind::DataRead
                                };
                                record_data_or_string_ref(
                                    insn,
                                    func_va,
                                    target,
                                    kind,
                                    str_map,
                                    strings,
                                    got_map,
                                    sym_map,
                                    &mut str_set,
                                    &mut string_refs,
                                    &mut xrefs,
                                );
                            }
                        }
                    }
                    if !is_write {
                        invalidate_a64_written_from_insn(&insn.mnemonic, &insn.operands, &mut adrp_pages);
                    }
                } else {
                    invalidate_a64_written_from_insn(&insn.mnemonic, &insn.operands, &mut adrp_pages);
                }
            }
            Architecture::X86_64 | Architecture::X86 => {
                if let Some(mref) = insn.mem_ref {
                    // Indirect call/jmp through PE IAT or ELF GOT
                    if matches!(insn.kind, InsnKind::Call | InsnKind::Branch) && insn.is_indirect {
                        if let Some(imp_name) = got_map.get(&mref) {
                            insn.resolved_target_name = Some(imp_name.clone());
                            insn.comment = Some(imp_name.clone());
                            if callee_set.insert(mref) {
                                callees.push(mref);
                            }
                            xrefs.push(XrefEntry {
                                from_va: insn.va,
                                from_func_va: Some(func_va),
                                to_va: mref,
                                kind: XrefKind::Call,
                                insn_text: format!("{} {}", insn.mnemonic, insn.operands),
                            });
                        } else {
                            xrefs.push(XrefEntry {
                                from_va: insn.va,
                                from_func_va: Some(func_va),
                                to_va: mref,
                                kind: XrefKind::DataRead,
                                insn_text: format!("{} {}", insn.mnemonic, insn.operands),
                            });
                        }
                    } else {
                        let default_kind = if insn.mnemonic == "lea" {
                            XrefKind::AddressLoad
                        } else if insn.operands.trim_start().starts_with("byte ptr")
                            || insn.operands.trim_start().starts_with("word ptr")
                            || insn.operands.trim_start().starts_with("dword ptr")
                            || insn.operands.trim_start().starts_with("qword ptr")
                            || insn.operands.trim_start().starts_with('[')
                        {
                            XrefKind::DataWrite
                        } else {
                            XrefKind::DataRead
                        };
                        record_data_or_string_ref(
                            insn,
                            func_va,
                            mref,
                            default_kind,
                            str_map,
                            strings,
                            got_map,
                            sym_map,
                            &mut str_set,
                            &mut string_refs,
                            &mut xrefs,
                        );
                    }
                } else if image.arch == Architecture::X86 {
                    // x86 32-bit immediate pointer to string / data (`push 0x405000`, `mov eax, 0x405000`)
                    if let Some(imm) = insn.immediate {
                        if imm > 0x10000 {
                            let cand = imm as u64;
                            if str_map.contains_key(&cand) || sym_map.contains_key(&cand) {
                                insn.mem_ref = Some(cand);
                                record_data_or_string_ref(
                                    insn,
                                    func_va,
                                    cand,
                                    XrefKind::AddressLoad,
                                    str_map,
                                    strings,
                                    got_map,
                                    sym_map,
                                    &mut str_set,
                                    &mut string_refs,
                                    &mut xrefs,
                                );
                            }
                        }
                    }
                }
            }
            Architecture::Arm32 => {
                if let Some(mref) = insn.mem_ref {
                    // ARM32 LDR Rd, [pc, #off] literal pool: dereference 32-bit pool constant if readable
                    let target = image
                        .read_u32_le(mref)
                        .map(u64::from)
                        .filter(|&v| str_map.contains_key(&v) || sym_map.contains_key(&v))
                        .unwrap_or(mref);
                    record_data_or_string_ref(
                        insn,
                        func_va,
                        target,
                        XrefKind::DataRead,
                        str_map,
                        strings,
                        got_map,
                        sym_map,
                        &mut str_set,
                        &mut string_refs,
                        &mut xrefs,
                    );
                }
            }
            Architecture::Unknown(_) => {}
        }
    }

    let switches = detect_switch_tables(image, func_va, func_end, &insns);
    let (cc, stack_frame) = analyze_stack_frame(&image.arch, default_cc, &insns);
    let (is_thunk, thunk_target) = detect_thunk(func_va, func_end, &insns);

    // Shrink instruction byte vecs cleanly before CFG clone
    for insn in &mut insns {
        insn.bytes.shrink_to_fit();
    }
    insns.shrink_to_fit();

    let cfg = build_cfg(func_va, func_end.saturating_sub(func_va), &insns, &switches);
    let cfg_meta = compute_cfg_metadata(&cfg, switches);

    (
        insns,
        cfg,
        cfg_meta,
        xrefs,
        callees,
        string_refs,
        stack_frame,
        cc,
        is_thunk,
        thunk_target,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_data_or_string_ref(
    insn: &mut Instruction,
    func_va: u64,
    target: u64,
    default_kind: XrefKind,
    str_map: &FxHashMap<u64, usize>,
    strings: &[StringEntry],
    got_map: &FxHashMap<u64, String>,
    sym_map: &FxHashMap<u64, String>,
    str_set: &mut FxHashSet<u64>,
    string_refs: &mut Vec<u64>,
    xrefs: &mut Vec<XrefEntry>,
) {
    if let Some(&s_idx) = str_map.get(&target) {
        let s_val = &strings[s_idx].value;
        let preview: String = s_val.chars().take(48).collect();
        insn.comment = Some(format!(
            "\"{}\"",
            preview.replace('\n', "\\n").replace('\r', "\\r")
        ));
        if str_set.insert(target) {
            string_refs.push(target);
        }
        xrefs.push(XrefEntry {
            from_va: insn.va,
            from_func_va: Some(func_va),
            to_va: target,
            kind: XrefKind::StringRef,
            insn_text: format!("{} {}", insn.mnemonic, insn.operands),
        });
    } else {
        if let Some(got_sym) = got_map.get(&target) {
            insn.resolved_target_name = Some(got_sym.clone());
            insn.comment = Some(format!("GOT:{got_sym}"));
        } else if let Some(sym) = sym_map.get(&target) {
            insn.resolved_target_name = Some(sym.clone());
            if insn.comment.is_none() {
                insn.comment = Some(sym.clone());
            }
        }
        xrefs.push(XrefEntry {
            from_va: insn.va,
            from_func_va: Some(func_va),
            to_va: target,
            kind: default_kind,
            insn_text: format!("{} {}", insn.mnemonic, insn.operands),
        });
    }
}

/// Zero-allocation AArch64 ADRP page invalidation directly from mnemonic + operand string.
fn invalidate_a64_written_from_insn(
    mnemonic: &str,
    operands: &str,
    adrp_pages: &mut [Option<(u64, u64)>; 32],
) {
    if mnemonic.starts_with("st")
        || matches!(
            mnemonic,
            "cmp" | "cmn" | "tst" | "ccmp" | "ccmn" | "cbz" | "cbnz" | "tbz" | "tbnz" | "br"
                | "blr" | "ret" | "b" | "bl" | "nop"
        )
        || mnemonic.starts_with("b.")
    {
        return;
    }
    let mut parts = operands.split(',');
    if let Some(first) = parts.next() {
        if let Some(idx) = parse_a64_reg(first) {
            adrp_pages[idx] = None;
        }
    }
    if mnemonic.starts_with("ldp") {
        if let Some(second) = parts.next() {
            if let Some(idx) = parse_a64_reg(second) {
                adrp_pages[idx] = None;
            }
        }
    }
}

fn trim_trailing_trap_insns(insns: &mut Vec<Instruction>) {
    // Only trim trailing alignment padding (`int3`, `nop`, zero-fill `00 00`, `.word 0`)
    // that occurs AFTER a real decoded Return / unconditional Branch / System terminator.
    // Never truncates raw bytes pre-decode (so instructions ending in 0x00/0x90 stay intact!).
    if insns.len() <= 1 {
        return;
    }
    let mut keep = insns.len();
    while keep > 1 {
        let last = &insns[keep - 1];
        let is_zero_fill = !last.bytes.is_empty() && last.bytes.iter().all(|&b| b == 0);
        let is_pad = last.kind == InsnKind::Nop
            || last.mnemonic == "int3"
            || is_zero_fill
            || (last.kind == InsnKind::Invalid
                && last.bytes.iter().all(|&b| b == 0 || b == 0xCC));
        if !is_pad {
            break;
        }
        keep -= 1;
    }
    if keep < insns.len()
        && matches!(
            insns[keep - 1].kind,
            InsnKind::Return | InsnKind::Branch | InsnKind::System
        )
    {
        insns.truncate(keep);
    }
}

fn detect_thunk(func_va: u64, func_end: u64, insns: &[Instruction]) -> (bool, Option<u64>) {
    if insns.is_empty() || insns.len() > 4 {
        return (false, None);
    }
    let Some(last) = insns.last() else {
        return (false, None);
    };
    if last.kind != InsnKind::Branch {
        return (false, None);
    }
    // Single `jmp target` or `jmp [rip+iat]` or AArch64 PLT (`adrp x16; ldr x17, [x16]; add; br x17`)
    if let Some(t) = last.branch_target {
        if t < func_va || t >= func_end {
            return (true, Some(t));
        }
    }
    if last.is_indirect {
        if let Some(m) = last.mem_ref {
            return (true, Some(m));
        }
        for i in insns.iter().rev().skip(1) {
            if let Some(m) = i.mem_ref {
                return (true, Some(m));
            }
        }
        return (true, None);
    }
    (false, None)
}

fn detect_switch_tables(
    image: &BinaryImage,
    func_va: u64,
    func_end: u64,
    insns: &[Instruction],
) -> Vec<SwitchTableInfo> {
    let mut tables = Vec::new();
    for (i, insn) in insns.iter().enumerate() {
        if !(insn.kind == InsnKind::Branch && insn.is_indirect) {
            continue;
        }
        let window_start = i.saturating_sub(10);
        let prev = &insns[window_start..i];

        // Find upper bound from preceding `cmp reg, imm` + `ja/jae/b.hi/b.hs`
        let mut max_cases: Option<usize> = None;
        let mut default_target: Option<u64> = None;
        let mut index_reg: Option<String> = None;
        let mut table_va: Option<u64> = None;

        for p in prev.iter().rev() {
            if default_target.is_none() && p.kind == InsnKind::CondBranch {
                if matches!(
                    p.mnemonic.as_str(),
                    "ja" | "jae" | "jg" | "jge" | "b.hi" | "b.hs" | "b.gt" | "b.ge"
                ) {
                    default_target = p.branch_target;
                }
            }
            if max_cases.is_none() && p.mnemonic == "cmp" {
                if let Some(imm) = p.immediate {
                    if (2..=512).contains(&imm) {
                        max_cases = Some((imm + 1) as usize);
                        index_reg = p
                            .operands
                            .split(',')
                            .next()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                    }
                }
            }
            if table_va.is_none() {
                if let Some(m) = p.mem_ref {
                    if image.section_at_va(m).is_some() {
                        table_va = Some(m);
                    }
                } else if let Some(ref mo) = p.mem_operand {
                    if mo.base.is_none() && mo.index.is_some() && mo.disp > 0x1000 {
                        let cand = mo.disp as u64;
                        if image.section_at_va(cand).is_some() {
                            table_va = Some(cand);
                        }
                    }
                }
            }
        }

        // Also check the indirect jmp itself for `[table_va + reg*scale]`
        if table_va.is_none() {
            if let Some(ref mo) = insn.mem_operand {
                if mo.index.is_some() && mo.disp > 0x1000 {
                    let cand = mo.disp as u64;
                    if image.section_at_va(cand).is_some() {
                        table_va = Some(cand);
                    }
                }
            }
        }

        let (Some(tva), Some(count)) = (table_va, max_cases) else {
            continue;
        };
        let count = count.min(256);

        // Try pointer-sized absolute targets first, then 32-bit signed table-relative offsets (PIC/x64/AArch64)
        let mut targets = Vec::new();
        let mut entry_size = if image.is_64bit { 8u8 } else { 4u8 };

        let mut abs_targets = Vec::new();
        for c in 0..count {
            let entry_va = tva + (c as u64) * u64::from(entry_size);
            if let Some(val) = image.read_ptr(entry_va) {
                if val >= func_va && val < func_end {
                    abs_targets.push((c as i64, val));
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        if abs_targets.len() >= 2 {
            targets = abs_targets;
        } else {
            // Try 32-bit signed offsets relative to `table_va` (standard GCC/Clang PIC jump tables)
            let mut rel32_targets = Vec::new();
            for c in 0..count {
                let entry_va = tva + (c as u64) * 4;
                if let Some(rel) = image.read_i32_le(entry_va) {
                    let cand = tva.wrapping_add_signed(i64::from(rel));
                    if cand >= func_va && cand < func_end {
                        rel32_targets.push((c as i64, cand));
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            if rel32_targets.len() >= 2 {
                entry_size = 4;
                targets = rel32_targets;
            }
        }

        if targets.len() >= 2 {
            tables.push(SwitchTableInfo {
                branch_va: insn.va,
                table_va: tva,
                index_reg,
                entry_size,
                targets,
                default_target,
            });
        }
    }
    tables
}

fn analyze_stack_frame(
    arch: &Architecture,
    default_cc: CallingConvention,
    insns: &[Instruction],
) -> (CallingConvention, StackFrameInfo) {
    let mut cc = default_cc;
    let mut frame_size = 0u64;
    let mut cur_depth = 0i64;
    let mut saved_regs = Vec::new();
    let mut uses_fp = false;
    let mut var_map: FxHashMap<i64, (u32, bool, bool)> = FxHashMap::default();
    let mut arg_regs_used = 0usize;
    let mut written_mask: u32 = 0;

    let callee_saved = cc.callee_saved_registers();
    let arg_regs = cc.arg_registers();

    for (idx, insn) in insns.iter().enumerate() {
        // Detect x86 __stdcall via `ret imm16`
        if *arch == Architecture::X86
            && insn.kind == InsnKind::Return
            && insn.immediate.is_some_and(|v| v > 0)
        {
            cc = CallingConvention::Stdcall;
        }

        if insn.stack_delta != 0 {
            cur_depth -= i64::from(insn.stack_delta);
            if cur_depth > 0 {
                frame_size = frame_size.max(cur_depth as u64);
            }
        }

        // Frame pointer check in prologue
        if idx < 12 {
            if (*arch == Architecture::X86_64
                && insn.mnemonic == "mov"
                && insn.operands == "rbp, rsp")
                || (*arch == Architecture::X86
                    && insn.mnemonic == "mov"
                    && insn.operands == "ebp, esp")
                || (*arch == Architecture::AArch64
                    && (insn.mnemonic == "mov" || insn.mnemonic == "add")
                    && insn.operands.starts_with("x29, sp"))
            {
                uses_fp = true;
            }
            // Callee-saved register saves in prologue (zero-alloc scan over operands)
            if insn.mnemonic == "push" || insn.mnemonic.starts_with("st") {
                for tok in insn
                    .operands
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter(|t| !t.is_empty())
                {
                    if callee_saved.iter().any(|&cs| cs == tok)
                        && !saved_regs.iter().any(|s| s == tok)
                    {
                        saved_regs.push(tok.to_string());
                    }
                }
            }
        }

        // Zero-allocation live-in argument register tracking across first 24 instructions
        if idx < 24 && !arg_regs.is_empty() {
            let is_store_or_cmp = insn.mnemonic.starts_with("st")
                || matches!(
                    insn.mnemonic.as_str(),
                    "cmp" | "cmn" | "tst" | "test" | "push" | "cbz" | "cbnz" | "tbz" | "tbnz"
                );
            let mut parts = insn.operands.split(',');
            let op0 = parts.next().unwrap_or("");
            // Source operands (all operands if store/cmp, else op1..)
            let src_iter = if is_store_or_cmp {
                insn.operands.as_str()
            } else {
                insn.operands
                    .split_once(',')
                    .map(|(_, r)| r)
                    .unwrap_or("")
            };
            for tok in src_iter
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
            {
                let canon = canonical_arg_reg(arch, tok);
                if let Some(pos) = arg_regs.iter().position(|&ar| ar == canon) {
                    if (written_mask & (1u32 << pos)) == 0 {
                        arg_regs_used = arg_regs_used.max(pos + 1);
                    }
                }
            }
            if !is_store_or_cmp && !op0.contains('[') {
                let dst = op0.trim();
                let canon = canonical_arg_reg(arch, dst);
                if let Some(pos) = arg_regs.iter().position(|&ar| ar == canon) {
                    written_mask |= 1u32 << pos;
                }
            }
        }

        // Record stack slot accesses (`[rbp - off]`, `[ebp ± off]`, `[rsp + off]`, `[sp + off]`, `[x29 ± off]`)
        if let Some(ref mem) = insn.mem_operand {
            if let Some(ref base) = mem.base {
                let is_stack_base = matches!(
                    base.as_str(),
                    "rsp" | "esp" | "rbp" | "ebp" | "sp" | "x29" | "fp"
                );
                if is_stack_base && mem.index.is_none() && mem.disp.abs() <= 0x4000 {
                    let is_prologue_or_epilogue = idx < 12 || idx + 12 >= insns.len();
                    let is_spill_insn = insn.mnemonic == "stp"
                        || insn.mnemonic == "ldp"
                        || insn.mnemonic == "str"
                        || insn.mnemonic == "ldr";
                    let touches_callee_saved = is_prologue_or_epilogue
                        && is_spill_insn
                        && insn
                            .operands
                            .split(|c: char| !c.is_ascii_alphanumeric())
                            .any(|tok| callee_saved.iter().any(|&cs| cs == tok));
                    let is_arg = matches!(base.as_str(), "rbp" | "ebp") && mem.disp >= 8;
                    let sz = u32::from(mem.size_bytes.max(1));
                    var_map
                        .entry(mem.disp)
                        .and_modify(|e| {
                            e.0 = e.0.max(sz);
                            e.2 = e.2 || touches_callee_saved;
                        })
                        .or_insert((sz, is_arg, touches_callee_saved));
                }
            }
        }
    }

    let ptr_sz = u64::from(arch.pointer_size());
    let saved_bytes = (saved_regs.len() as u64) * ptr_sz;
    let locals_size = frame_size.saturating_sub(saved_bytes);

    let mut vars: Vec<StackVar> = var_map
        .into_iter()
        .map(|(offset, (size, is_arg, is_saved_reg))| {
            let name = if is_saved_reg {
                if offset < 0 {
                    format!("saved_{:X}", -offset)
                } else {
                    format!("saved_{:X}", offset)
                }
            } else if is_arg {
                format!("arg_{:X}", offset)
            } else if offset < 0 {
                format!("var_{:X}", -offset)
            } else {
                format!("local_{:X}", offset)
            };
            let type_name = if is_saved_reg {
                if size >= 16 {
                    "reg_pair"
                } else {
                    "saved_reg"
                }
            } else {
                match size {
                    1 => "uint8_t",
                    2 => "uint16_t",
                    4 => "int32_t",
                    8 => "int64_t",
                    16 => "__int128",
                    _ => "void*",
                }
            }
            .to_string();
            StackVar {
                name,
                offset,
                size,
                type_name,
                is_arg,
                is_saved_reg,
            }
        })
        .collect();
    vars.sort_by_key(|v| v.offset);

    // Count x86 stack args if no reg args
    if arg_regs_used == 0 && *arch == Architecture::X86 {
        arg_regs_used = vars.iter().filter(|v| v.is_arg).count().min(8);
    }

    (
        cc,
        StackFrameInfo {
            frame_size,
            locals_size,
            saved_regs,
            arg_count: arg_regs_used,
            vars,
            uses_frame_pointer: uses_fp,
        },
    )
}

fn canonical_arg_reg<'a>(arch: &Architecture, reg: &'a str) -> &'a str {
    match arch {
        Architecture::AArch64 => match reg {
            "w0" => "x0",
            "w1" => "x1",
            "w2" => "x2",
            "w3" => "x3",
            "w4" => "x4",
            "w5" => "x5",
            "w6" => "x6",
            "w7" => "x7",
            other => other,
        },
        Architecture::X86_64 => match reg {
            "edi" | "di" | "dil" => "rdi",
            "esi" | "si" | "sil" => "rsi",
            "edx" | "dx" | "dl" => "rdx",
            "ecx" | "cx" | "cl" => "rcx",
            "r8d" | "r8w" | "r8b" => "r8",
            "r9d" | "r9w" | "r9b" => "r9",
            other => other,
        },
        _ => reg,
    }
}

fn build_cfg(
    func_va: u64,
    func_size: u64,
    insns: &[Instruction],
    switches: &[SwitchTableInfo],
) -> CfgGraph {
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
    for sw in switches {
        for &(_, target) in &sw.targets {
            if target >= func_va && target < func_end {
                leaders.insert(target);
            }
        }
        if let Some(def) = sw.default_target {
            if def >= func_va && def < func_end {
                leaders.insert(def);
            }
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
                let mut blk_insns = std::mem::take(&mut cur_insns);
                blk_insns.shrink_to_fit();
                blocks.push(BasicBlock {
                    id,
                    start_va,
                    end_va,
                    insns: blk_insns,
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
        cur_insns.shrink_to_fit();
        blocks.push(BasicBlock {
            id,
            start_va,
            end_va,
            insns: cur_insns,
            succs: Vec::new(),
            preds: Vec::new(),
        });
    }

    let switch_by_branch: FxHashMap<u64, &SwitchTableInfo> =
        switches.iter().map(|s| (s.branch_va, s)).collect();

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
                if let Some(sw) = switch_by_branch.get(&last.va) {
                    let mut seen_to = FxHashSet::default();
                    for &(_, t) in &sw.targets {
                        if let Some(&to_id) = block_by_start.get(&t) {
                            if seen_to.insert(to_id) {
                                blocks[i].succs.push(CfgEdge {
                                    from_block: i,
                                    to_block: to_id,
                                    to_va: t,
                                    kind: EdgeKind::SwitchCase,
                                });
                                pending_preds.push((to_id, i));
                                edge_count += 1;
                            }
                        }
                    }
                } else if let Some(t) = last.branch_target {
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

    // Correct mathematical Cyclomatic Complexity: E - N + 2 (signed!) -> 0 - 1 + 2 = 1
    let cc = (edge_count as isize - num_blocks as isize + 2).max(1) as usize;

    CfgGraph {
        function_va: func_va,
        blocks,
        cyclomatic_complexity: cc,
    }
}

/// Cooper-Harvey-Kennedy iterative dominator tree + back-edge / natural loop detection.
fn compute_cfg_metadata(cfg: &CfgGraph, switch_tables: Vec<SwitchTableInfo>) -> CfgMetadata {
    let n = cfg.blocks.len();
    if n <= 1 && switch_tables.is_empty() {
        return CfgMetadata::default();
    }
    if n == 0 {
        return CfgMetadata {
            switch_tables,
            ..CfgMetadata::default()
        };
    }

    // Iterative DFS postorder from entry block 0 (never stack-overflows)
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    visited[0] = true;
    while let Some((u, edge_idx)) = stack.last_mut() {
        let u_val = *u;
        if *edge_idx < cfg.blocks[u_val].succs.len() {
            let v = cfg.blocks[u_val].succs[*edge_idx].to_block;
            *edge_idx += 1;
            if v < n && !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            postorder.push(u_val);
            stack.pop();
        }
    }

    let mut rpo = postorder;
    rpo.reverse();
    let mut rpo_num = vec![usize::MAX; n];
    for (idx, &b) in rpo.iter().enumerate() {
        rpo_num[b] = idx;
    }

    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[0] = Some(0);

    let intersect = |mut b1: usize, mut b2: usize, idom: &[Option<usize>], rpo_num: &[usize]| -> usize {
        let mut guard = 0;
        while b1 != b2 && guard < n * 2 {
            guard += 1;
            while rpo_num[b1] > rpo_num[b2] {
                b1 = idom[b1].unwrap_or(0);
            }
            while rpo_num[b2] > rpo_num[b1] {
                b2 = idom[b2].unwrap_or(0);
            }
        }
        b1
    };

    let mut changed = true;
    let mut iter_guard = 0;
    while changed && iter_guard < 64 {
        changed = false;
        iter_guard += 1;
        for &b in rpo.iter().skip(1) {
            let mut new_idom: Option<usize> = None;
            for &p in &cfg.blocks[b].preds {
                if idom[p].is_some() {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect(p, cur, &idom, &rpo_num),
                    });
                }
            }
            if idom[b] != new_idom {
                idom[b] = new_idom;
                changed = true;
            }
        }
    }

    // Helper: does `a` dominate `b`?
    let dominates = |a: usize, mut b: usize| -> bool {
        let mut steps = 0;
        while steps <= n {
            if b == a {
                return true;
            }
            match idom[b] {
                Some(parent) if parent != b => b = parent,
                _ => return false,
            }
            steps += 1;
        }
        false
    };

    let mut back_edges = Vec::new();
    let mut loop_header_set = FxHashSet::default();
    for b in &cfg.blocks {
        if idom[b.id].is_none() {
            continue;
        }
        for e in &b.succs {
            if dominates(e.to_block, b.id) {
                back_edges.push((b.id, e.to_block));
                loop_header_set.insert(e.to_block);
            }
        }
    }
    let mut loop_headers: Vec<usize> = loop_header_set.into_iter().collect();
    loop_headers.sort_unstable();
    // Root has no proper immediate dominator
    idom[0] = None;

    CfgMetadata {
        dominators: idom,
        loop_headers,
        back_edges,
        switch_tables,
    }
}

fn build_nav_band(
    image: &BinaryImage,
    functions: &[FunctionInfo],
    strings: &[StringEntry],
) -> Vec<NavBandSegment> {
    let (min_va, max_va) = image.image_va_range();
    if max_va <= min_va {
        return Vec::new();
    }

    let mut raw: Vec<NavBandSegment> = Vec::new();

    // Seed section baselines
    for sec in &image.sections {
        if sec.size == 0 || !(sec.readable || sec.executable || sec.writable) {
            continue;
        }
        let kind = if sec.executable {
            NavBandKind::Unexplored
        } else if sec.writable {
            NavBandKind::WritableData
        } else {
            NavBandKind::ReadOnlyData
        };
        raw.push(NavBandSegment {
            start_va: sec.va,
            end_va: sec.va.saturating_add(sec.size),
            kind,
            label: Some(sec.name.clone()),
        });
    }

    // Build fixed-bucket overview (256 bins across full VA range) for ultra-crisp, O(1)-render IDA nav bar
    let bins = 256usize;
    let total_span = max_va - min_va;
    let mut bin_kind = vec![NavBandKind::Unexplored; bins];
    let mut bin_label: Vec<Option<String>> = vec![None; bins];

    let va_to_bin = |va: u64| -> usize {
        if va <= min_va {
            return 0;
        }
        let rel = va - min_va;
        let idx = ((rel as u128 * bins as u128) / total_span as u128) as usize;
        idx.min(bins - 1)
    };

    // Priority: Unexplored < WritableData < ReadOnlyData < StringData < Thunk < LibraryFunc < RegularFunc
    let prio = |k: NavBandKind| -> u8 {
        match k {
            NavBandKind::Unexplored => 0,
            NavBandKind::WritableData => 1,
            NavBandKind::ReadOnlyData => 2,
            NavBandKind::StringData => 3,
            NavBandKind::Thunk => 4,
            NavBandKind::LibraryFunc => 5,
            NavBandKind::RegularFunc => 6,
        }
    };

    for seg in &raw {
        let b0 = va_to_bin(seg.start_va);
        let b1 = va_to_bin(seg.end_va.saturating_sub(1));
        for b in b0..=b1 {
            if prio(seg.kind) >= prio(bin_kind[b]) {
                bin_kind[b] = seg.kind;
                bin_label[b] = seg.label.clone();
            }
        }
    }

    for s in strings {
        if s.va >= min_va && s.va < max_va {
            let b = va_to_bin(s.va);
            if prio(NavBandKind::StringData) > prio(bin_kind[b]) {
                bin_kind[b] = NavBandKind::StringData;
                bin_label[b] = Some(s.section.clone());
            }
        }
    }

    for f in functions {
        if f.va >= min_va && f.va < max_va {
            let kind = if f.is_import_stub || f.is_thunk {
                NavBandKind::Thunk
            } else if f.library_match.is_some() {
                NavBandKind::LibraryFunc
            } else {
                NavBandKind::RegularFunc
            };
            let b0 = va_to_bin(f.va);
            let b1 = va_to_bin(f.end_va.saturating_sub(1).max(f.va));
            for b in b0..=b1 {
                if prio(kind) >= prio(bin_kind[b]) {
                    bin_kind[b] = kind;
                    if bin_label[b].is_none() || prio(kind) > prio(bin_kind[b]) {
                        bin_label[b] = Some(f.name.clone());
                    }
                }
            }
        }
    }

    // Run-length compress contiguous identical bins into NavBandSegments
    let mut merged = Vec::new();
    let mut i = 0usize;
    while i < bins {
        let k = bin_kind[i];
        let lbl = bin_label[i].clone();
        let start_bin = i;
        while i + 1 < bins && bin_kind[i + 1] == k {
            i += 1;
        }
        let s_va = min_va + ((start_bin as u128 * total_span as u128) / bins as u128) as u64;
        let e_va = if i + 1 == bins {
            max_va
        } else {
            min_va + (((i + 1) as u128 * total_span as u128) / bins as u128) as u64
        };
        merged.push(NavBandSegment {
            start_va: s_va,
            end_va: e_va.max(s_va + 1),
            kind: k,
            label: lbl,
        });
        i += 1;
    }

    merged
}

fn extract_eh_frame_fdes(image: &BinaryImage) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let Some(eh_sec) = image
        .sections
        .iter()
        .find(|s| s.name == ".eh_frame" || s.name == "__eh_frame")
    else {
        return out;
    };
    let Some(eh_bytes) = image.read_bytes(eh_sec.va, eh_sec.file_size as usize) else {
        return out;
    };

    let mut bases = BaseAddresses::default().set_eh_frame(eh_sec.va);
    if let Some(text) = image
        .sections
        .iter()
        .find(|s| s.name == ".text" || s.name == "__text")
    {
        bases = bases.set_text(text.va);
    }

    let endian = if image.little_endian {
        RunTimeEndian::Little
    } else {
        RunTimeEndian::Big
    };
    let eh_frame = EhFrame::new(eh_bytes, endian);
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
    let mut seen = FxHashSet::default();

    for sec in image.sections.iter().filter(|s| s.executable && s.file_size > 0) {
        if sec.name == ".plt" || sec.name == ".plt.sec" || sec.name == ".plt.got" {
            continue;
        }
        let Some(bytes) = image.read_bytes(sec.va, sec.file_size as usize) else {
            continue;
        };
        let sec_end = sec.va.saturating_add(sec.size);
        match image.arch {
            Architecture::AArch64 => {
                for (i, w) in bytes.chunks_exact(4).enumerate() {
                    let insn = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                    let va = sec.va.saturating_add((i as u64) * 4);
                    // STP x29, x30, [sp, #-imm]! OR PACIBSP (0xD503237F)
                    if ((insn & 0xFFC0_7FFF) == 0xA980_7BFD || insn == 0xD503_237F)
                        && seen.insert(va)
                    {
                        out.push(va);
                    }
                }
            }
            Architecture::Arm32 => {
                for (i, w) in bytes.chunks_exact(4).enumerate() {
                    let insn = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                    let va = sec.va.saturating_add((i as u64) * 4);
                    // ARM32 PUSH {..., lr} / STMDB sp!, {..., lr}: 0xE92D4xxx
                    if (insn & 0xFFFF_F000) == 0xE92D_4000 && seen.insert(va) {
                        out.push(va);
                    }
                }
            }
            Architecture::X86_64 => {
                for i in 0..bytes.len().saturating_sub(4) {
                    // push rbp; mov rbp, rsp (55 48 89 E5 or 55 48 8B EC)
                    // or endbr64 (F3 0F 1E FA)
                    let is_frame = bytes[i] == 0x55
                        && bytes[i + 1] == 0x48
                        && ((bytes[i + 2] == 0x89 && bytes[i + 3] == 0xE5)
                            || (bytes[i + 2] == 0x8B && bytes[i + 3] == 0xEC));
                    let is_endbr = bytes[i] == 0xF3
                        && bytes[i + 1] == 0x0F
                        && bytes[i + 2] == 0x1E
                        && bytes[i + 3] == 0xFA;
                    // Frameless sub rsp, imm8 right after padding (0xCC/0x90) or ret (0xC3)
                    let is_frameless = i > 0
                        && matches!(bytes[i - 1], 0xCC | 0x90 | 0xC3)
                        && bytes[i] == 0x48
                        && bytes[i + 1] == 0x83
                        && bytes[i + 2] == 0xEC;
                    if is_frame || is_endbr || is_frameless {
                        let va = sec.va.saturating_add(i as u64);
                        if seen.insert(va) {
                            out.push(va);
                        }
                    }
                }
            }
            Architecture::X86 => {
                for i in 0..bytes.len().saturating_sub(5) {
                    // MSVC hotpatch: mov edi, edi; push ebp; mov ebp, esp (8B FF 55 8B EC)
                    if bytes[i] == 0x8B
                        && bytes[i + 1] == 0xFF
                        && bytes[i + 2] == 0x55
                        && bytes[i + 3] == 0x8B
                        && bytes[i + 4] == 0xEC
                    {
                        let va = sec.va.saturating_add(i as u64);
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
                            let va = sec.va.saturating_add(i as u64);
                            if seen.insert(va) {
                                out.push(va);
                            }
                        }
                    }
                }
                // Seed decoded direct CALL targets inside executable section for stripped PE32 binaries
                let insns = disassemble_range(&Architecture::X86, bytes, sec.va, None);
                for insn in insns {
                    if insn.kind == InsnKind::Call {
                        if let Some(target) = insn.branch_target {
                            if target >= sec.va && target < sec_end && seen.insert(target) {
                                out.push(target);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_strings_parallel(image: &BinaryImage) -> Vec<StringEntry> {
    let data_sections: Vec<_> = image
        .sections
        .iter()
        .filter(|s| {
            if s.file_size == 0 {
                return false;
            }
            let n = s.name.as_str();
            // Always scan explicit Mach-O string/const sections even if segment had X
            if matches!(
                n,
                "__cstring" | "__const" | "__objc_methname" | "__objc_classname" | "__objc_methtype"
            ) {
                return true;
            }
            if s.executable {
                return false;
            }
            // Skip unwinding/relocation/symbol-table metadata sections
            if n.contains("eh_frame")
                || n.contains("pdata")
                || n.contains("reloc")
                || n.contains("rela.")
                || n.contains("rel.")
                || n.contains("symtab")
                || n.contains("dynsym")
                || n.contains("hash")
            {
                return false;
            }
            s.readable
                || n.contains("rodata")
                || n.contains("rdata")
                || n.contains("data")
                || n.contains("cstring")
                || n.contains("const")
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

            // 1. ASCII / UTF-8 NUL-terminated strings
            let mut i = 0usize;
            while i < slice.len() {
                let start = i;
                let mut has_non_ascii = false;
                while i < slice.len() && slice[i] != 0 {
                    let b = slice[i];
                    if b == b'\t' || b == b'\n' || b == b'\r' || (0x20..=0x7e).contains(&b) {
                        i += 1;
                    } else if b >= 0xC2 && b <= 0xF4 {
                        // Validate UTF-8 sequence
                        let seq_len = if b < 0xE0 {
                            2
                        } else if b < 0xF0 {
                            3
                        } else {
                            4
                        };
                        if i + seq_len <= slice.len()
                            && std::str::from_utf8(&slice[i..i + seq_len])
                                .ok()
                                .and_then(|s| s.chars().next())
                                .is_some_and(|ch| !ch.is_control())
                        {
                            has_non_ascii = true;
                            i += seq_len;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                let len = i - start;
                if len >= 4 && i < slice.len() && slice[i] == 0 {
                    if let Ok(s) = std::str::from_utf8(&slice[start..i]) {
                        if s.chars().count() >= 4 {
                            found.push(StringEntry {
                                va: sec.va + start as u64,
                                value: s.to_string(),
                                encoding: if has_non_ascii {
                                    StringEncoding::Utf8
                                } else {
                                    StringEncoding::Ascii
                                },
                                section: sec.name.clone(),
                                xref_count: 0,
                            });
                        }
                    }
                }
                i += 1;
            }

            // 2. UTF-16LE (both even and odd alignments!)
            for align in 0..2usize {
                let mut j = align;
                while j + 1 < slice.len() {
                    let start = j;
                    let mut chars = Vec::new();
                    while j + 1 < slice.len() {
                        let lo = slice[j];
                        let hi = slice[j + 1];
                        if hi == 0 && (lo == b'\t' || lo == b'\n' || lo == b'\r' || (0x20..=0x7e).contains(&lo)) {
                            chars.push(lo);
                            j += 2;
                        } else {
                            break;
                        }
                    }
                    if chars.len() >= 4
                        && j + 1 < slice.len()
                        && slice[j] == 0
                        && slice[j + 1] == 0
                    {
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
            }

            // 3. UTF-16BE (2-byte aligned)
            let mut k = 0usize;
            while k + 1 < slice.len() {
                let start = k;
                let mut chars = Vec::new();
                while k + 1 < slice.len() {
                    let hi = slice[k];
                    let lo = slice[k + 1];
                    if hi == 0 && (0x20..=0x7e).contains(&lo) {
                        chars.push(lo);
                        k += 2;
                    } else {
                        break;
                    }
                }
                if chars.len() >= 6 && k + 1 < slice.len() && slice[k] == 0 && slice[k + 1] == 0 {
                    if let Ok(s) = String::from_utf8(chars) {
                        found.push(StringEntry {
                            va: sec.va + start as u64,
                            value: s,
                            encoding: StringEncoding::Utf16Be,
                            section: sec.name.clone(),
                            xref_count: 0,
                        });
                    }
                }
                k += 2;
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

/// Hard cap on AOB matches returned by [`scan_aob`] to prevent OOM on broad patterns (e.g. `??` / `00`).
pub const MAX_AOB_MATCHES: usize = 100_000;

fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_aob_byte_pair(hi: u8, lo: u8, tok: &str) -> Result<(u8, u8)> {
    let (hv, hm) = if hi == b'?' {
        (0u8, 0x00u8)
    } else if let Some(n) = parse_hex_nibble(hi) {
        (n << 4, 0xF0u8)
    } else {
        bail!("invalid AOB hex token: '{tok}'");
    };
    let (lv, lm) = if lo == b'?' {
        (0u8, 0x00u8)
    } else if let Some(n) = parse_hex_nibble(lo) {
        (n, 0x0Fu8)
    } else {
        bail!("invalid AOB hex token: '{tok}'");
    };
    Ok((hv | lv, hm | lm))
}

/// Parses an AOB byte pattern into `(value, mask)` pairs supporting `0x`-prefixes,
/// unspaced hex strings (`FD7B??A9`), full wildcards (`?`, `??`), and single-nibble wildcards (`4?`, `?F`).
pub fn parse_aob_pattern_masked(pattern: &str) -> Result<Vec<(u8, u8)>> {
    let mut out = Vec::new();
    for raw_tok in pattern.split_whitespace() {
        let tok = raw_tok
            .strip_prefix("0x")
            .or_else(|| raw_tok.strip_prefix("0X"))
            .unwrap_or(raw_tok);
        if tok.is_empty() {
            bail!("invalid AOB hex token: '{raw_tok}'");
        }
        let tb = tok.as_bytes();
        if tb.len() == 1 {
            if tb[0] == b'?' {
                out.push((0x00, 0x00));
            } else if let Some(n) = parse_hex_nibble(tb[0]) {
                out.push((n, 0xFF));
            } else {
                bail!("invalid AOB hex token: '{raw_tok}'");
            }
        } else if tb.len() % 2 == 0 {
            for pair in tb.chunks_exact(2) {
                out.push(parse_aob_byte_pair(pair[0], pair[1], raw_tok)?);
            }
        } else {
            bail!("invalid AOB hex token (odd hex digit count): '{raw_tok}'");
        }
    }
    if out.is_empty() {
        bail!("empty AOB pattern");
    }
    Ok(out)
}

pub fn parse_aob_pattern(pattern: &str) -> Result<Vec<Option<u8>>> {
    let masked = parse_aob_pattern_masked(pattern)?;
    let mut bytes = Vec::with_capacity(masked.len());
    for (val, mask) in masked {
        match mask {
            0x00 => bytes.push(None),
            0xFF => bytes.push(Some(val)),
            _ => bail!("single-nibble wildcard requires parse_aob_pattern_masked / scan_aob"),
        }
    }
    Ok(bytes)
}

pub fn scan_aob(
    image: &BinaryImage,
    analysis: Option<&AnalysisResult>,
    pattern: &str,
) -> Result<Vec<AobMatch>> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let pat = parse_aob_pattern_masked(pattern)?;
    let plen = pat.len();
    let data = &image.data;
    if data.len() < plen {
        return Ok(Vec::new());
    }

    let chunk_size = 256 * 1024;
    let num_chunks = data.len().div_ceil(chunk_size);
    let found_total = AtomicUsize::new(0);

    let mut matches: Vec<AobMatch> = (0..num_chunks)
        .into_par_iter()
        .flat_map(|c_idx| {
            if found_total.load(Ordering::Relaxed) >= MAX_AOB_MATCHES {
                return Vec::new();
            }
            let start = c_idx * chunk_size;
            let end = ((c_idx + 1) * chunk_size + plen - 1).min(data.len());
            let limit = ((c_idx + 1) * chunk_size).min(data.len().saturating_sub(plen - 1));
            let mut local = Vec::new();
            let (v0, m0) = pat[0];
            for pos in start..limit {
                if local.len() & 0xFF == 0
                    && found_total.load(Ordering::Relaxed) >= MAX_AOB_MATCHES
                {
                    break;
                }
                let Some(window) = data.get(pos..pos + plen) else {
                    break;
                };
                if (window[0] & m0) != v0 {
                    continue;
                }
                let mut ok = true;
                for (k, &(val, mask)) in pat.iter().enumerate().skip(1) {
                    if (window[k] & mask) != val {
                        ok = false;
                        break;
                    }
                }
                if ok && pos + plen <= end {
                    let prev = found_total.fetch_add(1, Ordering::Relaxed);
                    if prev >= MAX_AOB_MATCHES {
                        break;
                    }
                    let mapped_va = image.offset_to_va(pos);
                    let va = mapped_va.unwrap_or(0);
                    let section = image
                        .section_at_offset(pos)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "<raw>".to_string());
                    let function_va = mapped_va
                        .and_then(|mva| analysis.and_then(|a| a.function_at(mva)))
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
    matches.truncate(MAX_AOB_MATCHES);
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::demangle::demangle_symbol;
    use crate::core::loader::{load_binary, load_raw_bytes, shannon_entropy};
    use crate::core::project::apply_patches;
    use crate::core::search::{search_immediate, search_instructions, search_text};
    use crate::core::signatures::generate_signature;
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
    fn test_demangler_multi_abi() {
        // Itanium C++
        assert_eq!(
            demangle_symbol("_ZN3Foo3Bar3bazEiPKc").as_deref(),
            Some("Foo::Bar::baz(int, const char*)")
        );
        // Rust legacy
        assert_eq!(
            demangle_symbol("_ZN4core3ptr13drop_in_place17h0123456789abcdefE").as_deref(),
            Some("core::ptr::drop_in_place")
        );
        // MSVC C++
        let msvc = demangle_symbol("?Add@Calculator@@QEAAHHH@Z").unwrap();
        assert!(msvc.contains("Calculator::Add"), "got {msvc}");
    }

    #[test]
    fn test_types_db_c_parser_and_offsets() {
        let mut db = TypeDb::with_standard_types(true);
        let added = db
            .parse_and_add_c_decl(
                "struct Player { uint32_t id; uint8_t team; uint64_t hp_ptr; float pos[3]; };",
            )
            .unwrap();
        assert_eq!(added, vec!["Player"]);
        assert_eq!(db.size_of("Player"), Some(32));
        let f_hp = db.field_at_offset("Player", 8).unwrap();
        assert_eq!(f_hp.name, "hp_ptr");
        assert_eq!(f_hp.offset, 8);
    }

    #[test]
    fn test_disasm_aarch64_x86_64_and_arm32() {
        // AArch64: stp x29, x30, [sp, #-16]!; mov x29, sp; ret
        let a64 = [0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6];
        let insns = disassemble_range(&Architecture::AArch64, &a64, 0x1000, None);
        assert_eq!(insns.len(), 3);
        assert_eq!(insns[0].stack_delta, -16);
        assert_eq!(insns[2].kind, InsnKind::Return);

        // x86_64: push rbp; mov rbp, rsp; sub rsp, 0x20; xor eax, eax; ret
        let x64 = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x31, 0xc0, 0xc3];
        let xinsns = disassemble_range(&Architecture::X86_64, &x64, 0x140001000, None);
        assert_eq!(xinsns.len(), 5);
        assert_eq!(xinsns[0].kind, InsnKind::DataTransfer);
        assert_eq!(xinsns[2].kind, InsnKind::Arithmetic);
        assert_eq!(xinsns[2].stack_delta, -0x20);
        assert_eq!(xinsns[4].kind, InsnKind::Return);

        // ARM32: push {r4, lr}; mov r0, #1; pop {r4, pc}
        let arm = [
            0x10, 0x40, 0x2d, 0xe9, // push {r4, lr}
            0x01, 0x00, 0xa0, 0xe3, // mov r0, #1
            0x10, 0x80, 0xbd, 0xe8, // pop {r4, pc}
        ];
        let ainsns = disassemble_range(&Architecture::Arm32, &arm, 0x8000, None);
        assert_eq!(ainsns.len(), 3);
        assert_eq!(ainsns[2].kind, InsnKind::Return);
    }

    #[test]
    fn test_raw_binary_analysis_search_and_sigmaker() {
        let code = vec![
            0x55, 0x48, 0x89, 0xe5, // push rbp; mov rbp, rsp
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0xb8, 0x37, 0x13, 0x00, 0x00, // mov eax, 0x1337
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0x5d, 0xc3, // pop rbp; ret
        ];
        let img = Arc::new(load_raw_bytes("raw.bin", code, Architecture::X86_64, 0x1000));
        let res = analyze_binary(img.clone(), None).unwrap();
        assert!(!res.functions.is_empty());
        assert_eq!(res.functions[0].cyclomatic_complexity, 1);
        assert!(!res.nav_band.is_empty());

        let imm_hits = search_immediate(&res, 0x1337, 32);
        assert_eq!(imm_hits.len(), 1);
        let insn_hits = search_instructions(&res, "sub rsp", 32);
        assert_eq!(insn_hits.len(), 1);
        let _text_hits = search_text(&img, Some(&res), "nonexistent", false, 10);

        let sig = generate_signature(&img, &res, 0x1000, 32).unwrap();
        assert!(sig.is_unique);
        assert_eq!(sig.match_count, 1);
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
        assert!(res.functions.len() >= 17000, "got {} funcs", res.functions.len());
        assert!(res.strings.len() >= 2000, "got {} strings", res.strings.len());
        assert!(!res.xrefs_to.is_empty());
        assert!(!res.nav_band.is_empty());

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

    #[test]
    fn test_libil2cpp_stress_and_so_c_guard() {
        // 1. Verify opening a .so.c text file fails cleanly with an informative message
        let so_c = Path::new(r"C:\Users\Abhi\Coding\projects\void\helper\libs\libcrashlytics-trampoline.so.c");
        if so_c.exists() {
            let err = load_binary(so_c).expect_err(".so.c must not load as executable");
            let msg = format!("{err:#}");
            println!("[.so.c guard] error message: {msg}");
            assert!(
                msg.contains("text file") || msg.contains(".so.c"),
                "expected clear text/source error, got: {msg}"
            );
        }

        // 2. Stress test 44.3MB libil2cpp.so
        let p = Path::new(r"C:\Users\Abhi\Coding\projects\void\helper\lioslibs\libil2cpp.so");
        if !p.exists() {
            println!("skipping libil2cpp.so stress test: file not found");
            return;
        }
        let t_load = Instant::now();
        let img = Arc::new(load_binary(p).expect("load_binary(libil2cpp.so)"));
        let load_ms = t_load.elapsed().as_millis();
        println!(
            "[libil2cpp.so] loaded in {} ms: format={:?} arch={:?} sections={} exports={} imports={}",
            load_ms,
            img.format,
            img.arch,
            img.sections.len(),
            img.exports.len(),
            img.imports.len()
        );
        let res = analyze_binary(img, None).expect("analyze_binary(libil2cpp.so)");
        let total_insns: usize = res.disasm_by_func.values().map(|v| v.len()).sum();
        println!(
            "[libil2cpp.so] analyzed in {} ms: functions={}, total_insns={}, strings={}, xrefs_to={}, xrefs_from={}, switches={}, nav_band={}",
            res.analysis_time_ms,
            res.functions.len(),
            total_insns,
            res.strings.len(),
            res.xrefs_to.len(),
            res.xrefs_from.len(),
            res.switch_tables.len(),
            res.nav_band.len()
        );
        assert!(res.functions.len() >= 10_000, "got only {} funcs", res.functions.len());
        assert!(!res.nav_band.is_empty());

        // 3. Regression check: kernel32.dll CreateFileW 6-byte IAT thunk must NOT be truncated to 5B/db 0xff
        let k32 = Path::new(r"C:\Windows\System32\kernel32.dll");
        if k32.exists() {
            let kimg = Arc::new(load_binary(k32).expect("load kernel32.dll"));
            let kres = analyze_binary(kimg, None).expect("analyze kernel32.dll");
            if let Some(cfw) = kres.functions.iter().find(|f| f.name == "CreateFileW") {
                let insns = kres.disasm_by_func.get(&cfw.va).expect("CreateFileW insns");
                println!(
                    "[kernel32 CreateFileW] size={}B insns={:?}",
                    cfw.size,
                    insns
                        .iter()
                        .map(|i| format!("{} {}", i.mnemonic, i.operands))
                        .collect::<Vec<_>>()
                );
                assert!(cfw.size >= 6, "CreateFileW thunk truncated to {}B!", cfw.size);
                assert_ne!(
                    insns[0].kind,
                    InsnKind::Invalid,
                    "CreateFileW must not decode as invalid db 0xff"
                );
            }
        }
    }

    #[test]
    fn test_backend_regression_fixes() {
        use crate::core::project::{export_ghidra_python, export_ida_idc, export_patched_binary};
        use crate::core::types::ProjectAnnotations;
        use crate::core::types_db::parse_function_prototype;
        use crate::decompiler::sanitize_c_ident;

        // 1. C23 keywords sanitized
        for kw in ["bool", "true", "false", "nullptr", "constexpr", "typeof", "_Atomic", "_BitInt"] {
            assert_eq!(sanitize_c_ident(kw), format!("fn_{kw}"));
        }

        // 2. types_db: array decl formatting, Win64 LLP64 long, malformed braces, typedef cycle,
        //    i64::MIN literal, UTF-8 comments, paren-aware fn-ptr prototype, tab typedef
        let mut db_win = TypeDb::with_standard_types_for_target(true, true);
        assert_eq!(db_win.size_of("long"), Some(4));
        assert_eq!(db_win.size_of("unsigned long"), Some(4));
        let guid_decl = db_win.format_c_decl("GUID").expect("GUID decl");
        assert!(guid_decl.contains("uint8_t Data4[8];"), "bad GUID decl:\n{guid_decl}");
        assert!(!guid_decl.contains("uint8_t[8] Data4"), "invalid C array syntax:\n{guid_decl}");
        assert!(db_win.parse_and_add_c_decl("struct Broken } {").is_err());
        assert!(db_win.parse_and_add_c_decl("enum BrokenE } {").is_err());
        db_win.parse_and_add_c_decl("typedef\tB\tA;").expect("tab typedef A");
        db_win.parse_and_add_c_decl("typedef A B;").expect("typedef B");
        assert!(db_win.field_at_offset("A", 0).is_none());
        db_win
            .parse_and_add_c_decl("/* café comment */\nenum Edge { NEG_MIN = -9223372036854775808 };")
            .expect("i64::MIN enum + utf8 comment");
        let proto = parse_function_prototype("int register_cb(void *ctx, int (*cb)(int, void*), size_t n)")
            .expect("fn-ptr prototype");
        assert_eq!(proto.params.len(), 3, "params={:?}", proto.params);

        // 3. demangle: non-ASCII safety, checked arithmetic, MSVC recursion cap
        for bad in [
            "_ZNéééé17h0123456789abcdefE",
            "_ZN99999999999999999999999fooE",
            "_RNCééé",
            "_Z99999999999999999999foo",
            "_Z1aSzzzzzzzzzzzzzzz_i",
            &format!("?f@@YAX{}H@Z", "P".repeat(2000)),
        ] {
            let _ = demangle_symbol(bad);
        }

        // 4. AOB nibble wildcards, 0x-prefix, unspaced hex
        let masked = parse_aob_pattern_masked("2D E9 F0 4? ?F 0xAA FD7B??A9").expect("masked AOB");
        assert_eq!(
            masked,
            vec![
                (0x2D, 0xFF),
                (0xE9, 0xFF),
                (0xF0, 0xFF),
                (0x40, 0xF0),
                (0x0F, 0x0F),
                (0xAA, 0xFF),
                (0xFD, 0xFF),
                (0x7B, 0xFF),
                (0x00, 0x00),
                (0xA9, 0xFF),
            ]
        );
        let raw_img = Arc::new(load_raw_bytes(
            "nibble.bin",
            vec![0x2D, 0xE9, 0xF0, 0x4F, 0x2D, 0xE9, 0xF0, 0x5F],
            Architecture::Arm32,
            0x1000,
        ));
        let nib_hits = scan_aob(&raw_img, None, "2D E9 F0 4?").expect("nibble scan");
        assert_eq!(nib_hits.len(), 1);
        assert_eq!(nib_hits[0].file_offset, 0);

        // 5. search_immediate exact token match (0x1 must NOT match 0x10) + UTF-16LE non-ASCII
        let code = vec![
            0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax, 0x10
            0xBB, 0x01, 0x00, 0x00, 0x00, // mov ebx, 0x1
            0xC3, // ret
        ];
        let simg = Arc::new(load_raw_bytes("imm.bin", code, Architecture::X86_64, 0x1000));
        let sres = analyze_binary(simg, None).expect("analyze imm");
        let hits_1 = search_immediate(&sres, 1, 50);
        assert_eq!(hits_1.len(), 1, "hits_1={hits_1:?}");
        assert_eq!(hits_1[0].va, 0x1005);
        let mut utf16_blob: Vec<u8> = vec![0x00, 0x00];
        for cu in "Café".encode_utf16() {
            utf16_blob.extend_from_slice(&cu.to_le_bytes());
        }
        let uimg = load_raw_bytes("u16.bin", utf16_blob, Architecture::X86_64, 0x2000);
        let u_hits = search_text(&uimg, None, "café", false, 10);
        assert_eq!(u_hits.len(), 1, "u_hits={u_hits:?}");
        assert_eq!(u_hits[0].file_offset, 2);

        // 6. x64 SigMaker with ConstantOffsets: `cmp byte ptr [rip+0x1234], 0x7; ret; nop..`
        let sig_code = vec![
            0x80, 0x3D, 0x34, 0x12, 0x00, 0x00, 0x07, // cmp byte ptr [rip+0x1234], 7
            0xB8, 0x42, 0x00, 0x00, 0x00, // mov eax, 0x42
            0xC3, // ret
        ];
        let gimg = Arc::new(load_raw_bytes("sig.bin", sig_code, Architecture::X86_64, 0x4000));
        let gres = analyze_binary(gimg.clone(), None).expect("analyze sig");
        let sig = generate_signature(&gimg, &gres, 0x4000, 16).expect("gen sig");
        assert!(
            sig.pattern.starts_with("80 3D ?? ?? ?? ?? 07"),
            "expected disp32 wildcarded and imm8 07 preserved, got: {}",
            sig.pattern
        );

        // 7. reanalyze_after_patches updates xrefs_to, xrefs_from, and callers
        // 0x1000: call 0x1008 (e8 03 00 00 00); ret (c3); nop; nop
        // 0x1008: xor eax, eax (31 c0); ret (c3)
        let pcode = vec![
            0xE8, 0x03, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90, 0x31, 0xC0, 0xC3,
        ];
        let pimg = Arc::new(load_raw_bytes("patch.bin", pcode, Architecture::X86_64, 0x1000));
        let mut pres = analyze_binary(pimg, None).expect("analyze patch");
        assert!(
            pres.xrefs_to.get(&0x1008).is_some_and(|v| !v.is_empty()),
            "expected initial call xref to 0x1008"
        );
        let nop_patch = BytePatch {
            va: 0x1000,
            original: vec![0xE8, 0x03, 0x00, 0x00, 0x00],
            patched: vec![0x90, 0x90, 0x90, 0x90, 0x90],
            note: Some("nop call".into()),
        };
        reanalyze_after_patches(&mut pres, &[nop_patch]).expect("reanalyze patch");
        assert!(
            pres.xrefs_to.get(&0x1008).is_none_or(|v| v.is_empty()),
            "stale xref to 0x1008 remained after nop patch: {:?}",
            pres.xrefs_to.get(&0x1008)
        );
        if let Some(callee) = pres.function_at(0x1008) {
            assert!(!callee.callers.contains(&0x1000), "stale caller remained");
        }

        // 8. IDC / Ghidra script escaping (\r, \t) + SourceType.ANALYSIS for non-import
        let tmp = std::env::temp_dir();
        let idc_path = tmp.join("void_reverse_reg_test.idc");
        let py_path = tmp.join("void_reverse_reg_test.py");
        let mut ann = ProjectAnnotations::default();
        ann.comments.insert(0x1000, "line1\r\n\t\"quoted\"".into());
        export_ida_idc(&pres, &ann, &idc_path).expect("export idc");
        export_ghidra_python(&pres, &ann, &py_path).expect("export ghidra");
        let idc_txt = std::fs::read_to_string(&idc_path).expect("read idc");
        let py_txt = std::fs::read_to_string(&py_path).expect("read py");
        assert!(idc_txt.contains(r#"line1\r\n\t\"quoted\""#), "idc={idc_txt}");
        assert!(py_txt.contains(r#"line1\r\n\t\"quoted\""#), "py={py_txt}");
        assert!(!py_txt.contains("SourceType.IMPORTED"), "non-import tagged IMPORTED:\n{py_txt}");
        let _ = std::fs::remove_file(&idc_path);
        let _ = std::fs::remove_file(&py_path);

        // 9. Atomic export_patched_binary + .bak when overwriting live source file
        let live_bin = tmp.join("void_reverse_live_bak_test.bin");
        let bak_bin = tmp.join("void_reverse_live_bak_test.bin.bak");
        let _ = std::fs::remove_file(&bak_bin);
        std::fs::write(&live_bin, [0x90u8, 0x90, 0xC3]).expect("write live bin");
        let mut limg = load_raw_bytes("live.bin", vec![0x90, 0x90, 0xC3], Architecture::X86_64, 0x1000);
        limg.path = live_bin.display().to_string();
        export_patched_binary(
            &limg,
            &[BytePatch {
                va: 0x1000,
                original: vec![0x90],
                patched: vec![0xCC],
                note: None,
            }],
            &live_bin,
        )
        .expect("export patched live");
        assert_eq!(std::fs::read(&live_bin).unwrap(), vec![0xCC, 0x90, 0xC3]);
        assert_eq!(std::fs::read(&bak_bin).unwrap(), vec![0x90, 0x90, 0xC3]);
        let _ = std::fs::remove_file(&live_bin);
        let _ = std::fs::remove_file(&bak_bin);

        // 10. Big-endian read_ptr
        let mut be_img = load_raw_bytes(
            "be.bin",
            vec![0x12, 0x34, 0x56, 0x78],
            Architecture::Arm32,
            0x1000,
        );
        be_img.little_endian = false;
        assert_eq!(be_img.read_ptr(0x1000), Some(0x1234_5678));

        // 11. ARM32 register range stack_delta (`push {r4-r7, lr}` = -20) & truncated Thumb-2 no panic
        // ARM32 `push {r4-r7, lr}` = 0xE92D40F0 (LE: F0 40 2D E9)
        let arm_push = [0xF0, 0x40, 0x2D, 0xE9];
        let a_insns = disassemble_range(&Architecture::Arm32, &arm_push, 0x8000, None);
        assert_eq!(a_insns.len(), 1);
        assert_eq!(a_insns[0].stack_delta, -20, "insn={:?}", a_insns[0]);
        // Truncated Thumb-2 prefix (0xF000 with only 2 bytes left, VA odd for Thumb mode)
        let trunc_thumb = [0x00, 0xF0];
        let _ = disassemble_range(&Architecture::Arm32, &trunc_thumb, 0x8001, None);
        // Thumb-1 unconditional B +0x10 at 0x8000 (va=0x8000, pc=0x8004, imm11=8 -> 0xE008 -> LE: 08 E0)
        let thumb_b = [0x08, 0xE0];
        let tb_insns = disassemble_range(&Architecture::Arm32, &thumb_b, 0x8001, None);
        assert_eq!(tb_insns[0].branch_target, Some(0x8014), "tb={:?}", tb_insns[0]);
        // Thumb-1 LDR r0, [pc, #8] at 0x8000 (0x4802 -> LE: 02 48, aligned pc=0x8004 -> 0x800C)
        let thumb_ldr = [0x02, 0x48];
        let tl_insns = disassemble_range(&Architecture::Arm32, &thumb_ldr, 0x8001, None);
        assert_eq!(tl_insns[0].mem_ref, Some(0x800C), "tl={:?}", tl_insns[0]);
    }
}
