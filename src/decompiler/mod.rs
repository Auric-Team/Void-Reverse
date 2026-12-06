pub mod emit;
pub mod ir;
pub mod opt;
pub mod structurer;

use crate::core::types::{AnalysisResult, ProjectAnnotations};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecompiledTokenKind {
    Keyword,
    Type,
    FunctionName,
    Variable,
    Number,
    StringLit,
    Operator,
    Punctuation,
    Comment,
    Label,
    SymbolRef,
}

#[derive(Debug, Clone)]
pub struct DecompiledToken {
    pub text: String,
    pub kind: DecompiledTokenKind,
    pub target_va: Option<u64>,
    pub var_name: Option<String>,
    pub type_name: Option<String>,
    pub field_name: Option<String>,
}

impl DecompiledToken {
    pub fn new(text: impl Into<String>, kind: DecompiledTokenKind, target_va: Option<u64>) -> Self {
        Self {
            text: text.into(),
            kind,
            target_va,
            var_name: None,
            type_name: None,
            field_name: None,
        }
    }

    pub fn var_tok(name: impl Into<String>) -> Self {
        let s = name.into();
        Self {
            var_name: Some(s.clone()),
            text: s,
            kind: DecompiledTokenKind::Variable,
            target_va: None,
            type_name: None,
            field_name: None,
        }
    }

    pub fn type_tok(ty: impl Into<String>) -> Self {
        let s = ty.into();
        Self {
            type_name: Some(s.clone()),
            text: s,
            kind: DecompiledTokenKind::Type,
            target_va: None,
            var_name: None,
            field_name: None,
        }
    }

    pub fn field_tok(field: impl Into<String>) -> Self {
        let s = field.into();
        Self {
            field_name: Some(s.clone()),
            text: s,
            kind: DecompiledTokenKind::Variable,
            target_va: None,
            var_name: None,
            type_name: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecompiledLine {
    pub line_no: usize,
    pub source_va: Option<u64>,
    pub source_vas: Vec<u64>,
    pub indent: u8,
    pub tokens: Vec<DecompiledToken>,
    pub plain: String,
}

#[derive(Debug, Clone)]
pub struct DecompiledVarInfo {
    pub name: String,
    pub orig_name: String,
    pub ty: String,
    pub storage: Option<String>,
    pub stack_offset: Option<i64>,
    pub is_param: bool,
}

#[derive(Debug, Clone)]
pub struct DecompiledFunction {
    pub va: u64,
    pub name: String,
    pub signature: String,
    pub calling_convention: String,
    pub lines: Vec<DecompiledLine>,
    /// 0-based first line index for each backing instruction VA.
    pub va_to_line: FxHashMap<u64, usize>,
    /// 0-based list of all C line indices corresponding to a given instruction VA.
    pub va_to_lines: FxHashMap<u64, Vec<usize>>,
    /// Indexed by 0-based line index -> all instruction VAs backing that C line.
    pub line_to_vas: Vec<Vec<u64>>,
    pub local_vars: Vec<DecompiledVarInfo>,
    pub warnings: Vec<String>,
}

impl DecompiledFunction {
    pub fn vas_for_line(&self, line_idx: usize) -> &[u64] {
        self.line_to_vas
            .get(line_idx)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn lines_for_va(&self, va: u64) -> &[usize] {
        self.va_to_lines
            .get(&va)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn find_var(&self, name: &str) -> Option<&DecompiledVarInfo> {
        self.local_vars
            .iter()
            .find(|v| v.name == name || v.orig_name == name)
    }
}

#[derive(Debug, Clone)]
pub struct ExportStats {
    pub output_path: String,
    pub functions_exported: usize,
    pub failed_functions: usize,
    pub declarations_count: usize,
    pub strings_exported: usize,
    pub total_lines: usize,
    pub bytes_written: u64,
    pub elapsed_ms: u64,
}

pub type ExportCStats = ExportStats;

pub fn decompile_function(
    analysis: &AnalysisResult,
    func_va: u64,
    annotations: &ProjectAnnotations,
) -> DecompiledFunction {
    let mut lifted = ir::lift_function(analysis, func_va, annotations);
    opt::optimize_function(&mut lifted);
    opt::apply_annotations_and_types(&mut lifted, analysis, annotations);
    let structured = structurer::structure_cfg(&lifted);
    emit::emit_function(analysis, &lifted, &structured, annotations)
}

pub fn decompile_function_with_lookup(
    analysis: &AnalysisResult,
    func_va: u64,
    annotations: &ProjectAnnotations,
    lookup: &ir::SymbolLookup,
) -> DecompiledFunction {
    let mut lifted = ir::lift_function_with_lookup(analysis, func_va, annotations, lookup);
    opt::optimize_function(&mut lifted);
    opt::apply_annotations_and_types(&mut lifted, analysis, annotations);
    let structured = structurer::structure_cfg(&lifted);
    emit::emit_function(analysis, &lifted, &structured, annotations)
}

fn build_large_stack_pool() -> anyhow::Result<rayon::ThreadPool> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 16))
        .unwrap_or(4);
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(16 * 1024 * 1024)
        .thread_name(|i| format!("void-decomp-{i}"))
        .build()
        .map_err(|e| anyhow::anyhow!("failed to build decompiler thread pool: {e}"))
}

fn panic_payload_to_string(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

pub fn export_header_h(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
) -> anyhow::Result<usize> {
    const CHUNK_SIZE: usize = 512;
    let pool = build_large_stack_pool()?;
    let lookup = ir::SymbolLookup::build(analysis, annotations);

    let file = File::create(out_path)?;
    let mut writer = BufWriter::with_capacity(512 * 1024, file);
    writer.write_all(b"#pragma once\n\n")?;
    writer.write_all(emit::emit_file_header(analysis, annotations).as_bytes())?;
    writer.write_all(b"// Function prototypes\n")?;

    let mut written = 0usize;
    for chunk in analysis.functions.chunks(CHUNK_SIZE) {
        let sigs: Vec<String> = pool.install(|| {
            chunk
                .par_iter()
                .map(|f| {
                    match catch_unwind(AssertUnwindSafe(|| {
                        let mut lf =
                            ir::lift_function_with_lookup(analysis, f.va, annotations, &lookup);
                        opt::optimize_function(&mut lf);
                        opt::apply_annotations_and_types(&mut lf, analysis, annotations);
                        format!("{}; // 0x{:X}\n", emit::format_signature(&lf), lf.va)
                    })) {
                        Ok(s) => s,
                        Err(e) => format!(
                            "// [DECOMPILE-ERROR] 0x{:X} ({}): {}\n",
                            f.va,
                            f.name,
                            panic_payload_to_string(e)
                        ),
                    }
                })
                .collect()
        });
        for line in sigs {
            writer.write_all(line.as_bytes())?;
            written += 1;
        }
    }
    writer.flush()?;
    Ok(written)
}

/// Bounded-memory, crash-safe streaming C exporter for arbitrarily large binaries
/// (including 44MB+ / 200k+ function IL2CPP libraries).
///
/// - Uses a dedicated 16 MB-stack Rayon thread pool (eliminating Windows 1 MB stack overflows).
/// - Processes functions in bounded 512-function chunks, streaming emitted C bodies directly
///   to a temporary disk file and dropping each chunk's ASTs immediately (~15-30 MB peak RAM).
/// - Wraps every function in `catch_unwind` so a pathological function emits an error comment
///   and increments `failed_functions` without ever crashing the application.
pub fn export_all_to_c_file<F>(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
    mut on_progress: F,
) -> anyhow::Result<ExportCStats>
where
    F: FnMut(f32, &str),
{
    const CHUNK_SIZE: usize = 512;

    let start = Instant::now();
    let total_funcs = analysis.functions.len();
    on_progress(0.01, "Initializing streaming decompiler pool...");

    let pool = build_large_stack_pool()?;
    let mut lookup = ir::SymbolLookup::build(analysis, annotations);
    let header = emit::emit_file_header(analysis, annotations);

    // Precompute deterministic unique C identifier for every function VA (small: ~10 MB for 200k fns)
    let mut seen_fn_names: FxHashSet<String> = FxHashSet::default();
    seen_fn_names.reserve(total_funcs);
    let mut unique_names: Vec<String> = Vec::with_capacity(total_funcs);
    for f in &analysis.functions {
        let raw = annotations
            .renames
            .get(&f.va)
            .map(String::as_str)
            .unwrap_or(&f.name);
        let base = sanitize_c_ident(raw);
        let uname = if seen_fn_names.insert(base.clone()) {
            base
        } else {
            let mut disambig = format!("{base}_{:X}", f.va);
            let mut salt = 1usize;
            while !seen_fn_names.insert(disambig.clone()) {
                disambig = format!("{base}_{:X}_{salt}", f.va);
                salt += 1;
            }
            disambig
        };
        lookup.func_by_va.insert(f.va, uname.clone());
        unique_names.push(uname);
    }

    // Track ALL directly/indirectly referenced function VAs so void-inferred callees whose return value
    // is assigned by any caller promote cleanly to `__int64` (zero `void value not ignored` errors).
    let mut called_vas: FxHashSet<u64> = FxHashSet::default();
    for f in &analysis.functions {
        if !f.callers.is_empty() {
            called_vas.insert(f.va);
        }
        for &callee in &f.callees {
            called_vas.insert(callee);
        }
    }
    for &va in analysis.xrefs_to.keys() {
        called_vas.insert(va);
    }

    // Fast chunked arity + direct-callee scan (<= 60k functions exact optimized arity + exact called VAs)
    let mut arity_map: FxHashMap<u64, usize> = FxHashMap::default();
    arity_map.reserve(total_funcs);
    if total_funcs <= 60_000 {
        on_progress(0.05, &format!("Computing signatures for {total_funcs} functions..."));
        for chunk in analysis.functions.chunks(CHUNK_SIZE) {
            let chunk_meta: Vec<(u64, usize, Vec<u64>)> = pool.install(|| {
                chunk
                    .par_iter()
                    .map(|f| {
                        let (count, direct_callees) = catch_unwind(AssertUnwindSafe(|| {
                            let mut lf =
                                ir::lift_function_with_lookup(analysis, f.va, annotations, &lookup);
                            opt::optimize_function(&mut lf);
                            opt::apply_annotations_and_types(&mut lf, analysis, annotations);
                            let mut cvas = Vec::new();
                            for blk in &lf.blocks {
                                for stmt in &blk.stmts {
                                    match stmt {
                                        ir::IrStmt::CallStmt {
                                            target: ir::CallTarget::Direct { va, .. },
                                            ..
                                        } if *va != 0 => cvas.push(*va),
                                        ir::IrStmt::Return {
                                            value:
                                                Some(ir::IrExpr::Call {
                                                    target: ir::CallTarget::Direct { va, .. },
                                                    ..
                                                }),
                                            ..
                                        } if *va != 0 => cvas.push(*va),
                                        _ => {}
                                    }
                                }
                            }
                            (lf.params.len(), cvas)
                        }))
                        .unwrap_or_else(|_| (f.stack_frame.arg_count, Vec::new()));
                        (f.va, count, direct_callees)
                    })
                    .collect()
            });
            for (va, cnt, cvas) in chunk_meta {
                arity_map.insert(va, cnt);
                for cv in cvas {
                    called_vas.insert(cv);
                }
            }
        }
    } else {
        for f in &analysis.functions {
            arity_map.insert(f.va, f.stack_frame.arg_count);
        }
    }

    // Stream function bodies into a sibling temporary file so RAM stays strictly bounded
    let tmp_bodies_path = out_path.with_extension(format!(
        "void_tmp_{}_{}.c",
        std::process::id(),
        start.elapsed().as_nanos()
    ));
    let tmp_file = File::create(&tmp_bodies_path)?;
    let mut body_writer = BufWriter::with_capacity(2 * 1024 * 1024, tmp_file);

    struct ChunkItem {
        va: u64,
        cname: String,
        sig: String,
        body: String,
        line_cnt: usize,
        refs: Vec<String>,
        called: Vec<String>,
        conds: Vec<String>,
        failed: bool,
    }

    let mut func_sigs: Vec<(u64, String, String)> = Vec::with_capacity(total_funcs);
    let mut referenced_globals: FxHashSet<String> = FxHashSet::default();
    let mut called_names: FxHashSet<String> = FxHashSet::default();
    let mut referenced_conds: FxHashSet<String> = FxHashSet::default();
    let mut body_lines_total = 0usize;
    let mut failed_functions = 0usize;
    let mut processed = 0usize;

    on_progress(0.15, &format!("Streaming {total_funcs} functions to disk..."));

    let stream_res: anyhow::Result<()> = (|| {
        for (chunk_idx, func_chunk) in analysis.functions.chunks(CHUNK_SIZE).enumerate() {
            let base_idx = chunk_idx * CHUNK_SIZE;
            let name_chunk = &unique_names[base_idx..base_idx + func_chunk.len()];

            let items: Vec<ChunkItem> = pool.install(|| {
                func_chunk
                    .par_iter()
                    .zip(name_chunk.par_iter())
                    .map(|(f, unique_cname)| {
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            let mut lf = ir::lift_function_with_lookup(
                                analysis,
                                f.va,
                                annotations,
                                &lookup,
                            );
                            opt::optimize_function(&mut lf);
                            opt::apply_annotations_and_types(&mut lf, analysis, annotations);
                            lf.name = unique_cname.clone();
                            if lf.return_type == "void"
                                && called_vas.contains(&lf.va)
                                && !annotations.func_prototypes.contains_key(&lf.va)
                            {
                                lf.return_type = "__int64".to_string();
                            }
                            let structured = structurer::structure_cfg(&lf);
                            let decomp = emit::emit_function_with_arity(
                                analysis,
                                &lf,
                                &structured,
                                annotations,
                                Some(&arity_map),
                            );
                            let mut buf = String::with_capacity(decomp.lines.len() * 44 + 128);
                            buf.push_str(&format!(
                                "\n//----- ({:016X}) ----------------------------------------------------\n",
                                lf.va
                            ));
                            let mut line_cnt = 2usize;
                            let mut refs = Vec::new();
                            let mut called = Vec::new();
                            let mut conds = Vec::new();
                            for (li, line) in decomp.lines.iter().enumerate() {
                                buf.push_str(&line.plain);
                                buf.push('\n');
                                line_cnt += 1;
                                for tok in &line.tokens {
                                    match tok.kind {
                                        DecompiledTokenKind::SymbolRef => {
                                            refs.push(tok.text.clone());
                                        }
                                        DecompiledTokenKind::FunctionName if li > 0 => {
                                            called.push(tok.text.clone());
                                        }
                                        DecompiledTokenKind::Variable
                                            if tok.text.starts_with("cond_") =>
                                        {
                                            conds.push(tok.text.clone());
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            ChunkItem {
                                va: lf.va,
                                cname: unique_cname.clone(),
                                sig: decomp.signature,
                                body: buf,
                                line_cnt,
                                refs,
                                called,
                                conds,
                                failed: false,
                            }
                        }));

                        match res {
                            Ok(item) => item,
                            Err(payload) => {
                                let msg = panic_payload_to_string(payload);
                                let sig = format!("__int64 {unique_cname}(__VOID_VARARGS)");
                                let body = format!(
                                    "\n//----- ({:016X}) ----------------------------------------------------\n\
                                     // [DECOMPILE-ERROR] 0x{:X} ({}): {}\n\
                                     {sig}\n{{\n  return 0;\n}}\n",
                                    f.va, f.va, f.name, msg
                                );
                                ChunkItem {
                                    va: f.va,
                                    cname: unique_cname.clone(),
                                    sig,
                                    body,
                                    line_cnt: 7,
                                    refs: Vec::new(),
                                    called: Vec::new(),
                                    conds: Vec::new(),
                                    failed: true,
                                }
                            }
                        }
                    })
                    .collect()
            });

            // Write this 512-function batch straight to disk and drop all bodies before next batch!
            for item in items {
                if item.failed {
                    failed_functions += 1;
                }
                body_writer.write_all(item.body.as_bytes())?;
                body_lines_total += item.line_cnt;
                func_sigs.push((item.va, item.cname, item.sig));
                for r in item.refs {
                    referenced_globals.insert(r);
                }
                for c in item.called {
                    called_names.insert(c);
                }
                for cd in item.conds {
                    referenced_conds.insert(cd);
                }
            }

            processed += func_chunk.len();
            let pct = 0.15 + 0.72 * (processed as f32 / total_funcs.max(1) as f32);
            on_progress(pct, &format!("Decompiled {processed}/{total_funcs} functions"));
        }
        body_writer.flush()?;
        Ok(())
    })();

    drop(body_writer);
    if let Err(err) = stream_res {
        let _ = std::fs::remove_file(&tmp_bodies_path);
        return Err(err);
    }

    for (_, cname, _) in &func_sigs {
        referenced_globals.remove(cname);
    }
    for imp in &analysis.image.imports {
        if !imp.name.is_empty() {
            referenced_globals.remove(&sanitize_c_ident(&imp.name));
        }
    }

    on_progress(0.90, "Writing declarations and assembling .c output...");

    let (decls, data_decls) = emit::emit_declarations_and_data(
        analysis,
        annotations,
        &func_sigs,
        &called_names,
        &referenced_globals,
        &referenced_conds,
    );

    let assemble_res: anyhow::Result<(usize, u64)> = (|| {
        let out_file = File::create(out_path)?;
        let mut out_writer = BufWriter::with_capacity(2 * 1024 * 1024, out_file);
        let mut total_lines = body_lines_total;
        let mut bytes_written = 0u64;

        for chunk in [&header, &decls, &data_decls] {
            out_writer.write_all(chunk.as_bytes())?;
            bytes_written += chunk.len() as u64;
            total_lines += chunk.bytes().filter(|&b| b == b'\n').count();
        }

        let mut body_reader = BufReader::with_capacity(2 * 1024 * 1024, File::open(&tmp_bodies_path)?);
        let copied = std::io::copy(&mut body_reader, &mut out_writer)?;
        bytes_written += copied;
        out_writer.flush()?;
        Ok((total_lines, bytes_written))
    })();

    let _ = std::fs::remove_file(&tmp_bodies_path);
    let (total_lines, bytes_written) = assemble_res?;

    on_progress(1.0, "Export complete");

    Ok(ExportCStats {
        output_path: out_path.display().to_string(),
        functions_exported: total_funcs,
        failed_functions,
        declarations_count: func_sigs.len(),
        strings_exported: analysis.strings.len(),
        total_lines,
        bytes_written,
        elapsed_ms: start.elapsed().as_millis() as u64,
    })
}

pub fn export_all_to_c(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
    progress: impl Fn(f32, &str) + Sync,
) -> anyhow::Result<ExportStats> {
    export_all_to_c_file(analysis, annotations, out_path, |pct, msg| {
        progress(pct, msg);
    })
}

pub fn format_c_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn sanitize_c_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (i, ch) in name.chars().enumerate() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            if i == 0 && ch.is_ascii_digit() {
                out.push('_');
            }
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("unnamed");
    }
    if matches!(
        out.as_str(),
        "_errno"
            | "errno"
            | "stdin"
            | "stdout"
            | "stderr"
            | "NULL"
            | "EOF"
            | "main"
            | "int"
            | "char"
            | "void"
            | "return"
            | "if"
            | "else"
            | "while"
            | "for"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "break"
            | "continue"
            | "goto"
            | "sizeof"
            | "typedef"
            | "struct"
            | "union"
            | "enum"
            | "const"
            | "static"
            | "extern"
            | "inline"
            | "restrict"
            | "volatile"
            | "signed"
            | "unsigned"
            | "short"
            | "long"
            | "float"
            | "double"
            | "auto"
            | "register"
            | "bool"
            | "true"
            | "false"
            | "nullptr"
            | "constexpr"
            | "typeof"
            | "typeof_unqual"
            | "alignas"
            | "alignof"
            | "static_assert"
            | "thread_local"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_BitInt"
            | "_Bool"
            | "_Complex"
            | "_Decimal32"
            | "_Decimal64"
            | "_Decimal128"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
    ) {
        return format!("fn_{out}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::analyzer::analyze_binary;
    use crate::core::loader::load_binary;
    use crate::core::types::*;
    use crate::decompiler::ir::{AbiConv, LiftedBlock, LiftedFunction};
    use crate::decompiler::structurer::structure_cfg;
    use std::sync::Arc;

    fn mk_insn(va: u64, mn: &str, ops: &str, kind: InsnKind) -> Instruction {
        Instruction {
            va,
            bytes: vec![0, 0, 0, 0],
            mnemonic: mn.to_string(),
            operands: ops.to_string(),
            kind,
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
        }
    }

    #[test]
    fn test_a64_abi_movk_folding_and_sync_map() {
        let img = Arc::new(BinaryImage {
            file_name: "synth_a64.so".to_string(),
            format: BinaryFormat::Elf64,
            arch: Architecture::AArch64,
            is_64bit: true,
            little_endian: true,
            ..BinaryImage::default()
        });
        let insns = vec![
            mk_insn(0x1000, "stp", "x29, x30, [sp, #-0x30]!", InsnKind::DataTransfer),
            mk_insn(0x1004, "stp", "x21, x22, [sp, #0x10]", InsnKind::DataTransfer),
            mk_insn(0x1008, "mov", "x29, sp", InsnKind::DataTransfer),
            mk_insn(0x100C, "mov", "w21, #0xa319", InsnKind::Arithmetic),
            mk_insn(0x1010, "mov", "w22, #0x6935", InsnKind::Arithmetic),
            mk_insn(0x1014, "movk", "w21, #0xea5d, lsl #16", InsnKind::Arithmetic),
            mk_insn(0x1018, "movk", "w22, #0x1481, lsl #16", InsnKind::Arithmetic),
            mk_insn(0x101C, "stur", "w22, [x29, #-0x24]", InsnKind::DataTransfer),
            mk_insn(0x1020, "ldur", "w1, [x29, #-0x24]", InsnKind::DataTransfer),
            mk_insn(0x1024, "add", "w0, w0, w21", InsnKind::Arithmetic),
            mk_insn(0x1028, "eor", "w0, w0, w1", InsnKind::Arithmetic),
            mk_insn(0x102C, "ldp", "x21, x22, [sp, #0x10]", InsnKind::DataTransfer),
            mk_insn(0x1030, "ldp", "x29, x30, [sp], #0x30", InsnKind::DataTransfer),
            mk_insn(0x1034, "ret", "", InsnKind::Return),
        ];
        let mut analysis = AnalysisResult {
            image: img,
            ..AnalysisResult::default()
        };
        analysis.functions.push(FunctionInfo {
            va: 0x1000,
            end_va: 0x1038,
            size: 0x38,
            name: "test_a64_fn".to_string(),
            is_export: true,
            is_import_stub: false,
            source: FunctionSource::Export,
            insn_count: insns.len(),
            block_count: 1,
            cyclomatic_complexity: 1,
            callers: Vec::new(),
            callees: Vec::new(),
            string_refs: Vec::new(),
            demangled_name: None,
            calling_convention: CallingConvention::Aapcs64,
            prototype: None,
            stack_frame: StackFrameInfo::default(),
            is_thunk: false,
            thunk_target: None,
            library_match: None,
        });
        analysis.func_index_by_va.insert(0x1000, 0);
        analysis.disasm_by_func.insert(0x1000, insns);

        let decomp = decompile_function(&analysis, 0x1000, &ProjectAnnotations::default());
        let text: String = decomp
            .lines
            .iter()
            .map(|l| l.plain.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        assert!(!decomp.signature.contains("__fastcall"), "sig: {}", decomp.signature);
        assert_eq!(decomp.calling_convention, "AAPCS64");
        assert!(!text.contains("0xA319"), "dead initial mov leaked:\n{text}");
        assert!(!text.contains("0x6935"), "dead initial mov leaked:\n{text}");
        assert!(text.contains("0xEA5DA319"), "expected folded movk const:\n{text}");
        assert!(text.contains("0x14816935"), "expected preserved stur local store:\n{text}");
        let ret_lines = decomp.lines_for_va(0x1034);
        assert!(!ret_lines.is_empty(), "expected ret VA mapped in va_to_lines");
        assert!(decomp.lines[ret_lines[0]].plain.contains("return"));
        for l in &decomp.lines {
            if let Some(ft) = l.tokens.first() {
                assert!(
                    !(!ft.text.is_empty() && ft.text.chars().all(|c| c == ' ')),
                    "leading indent whitespace token found on line {}",
                    l.line_no
                );
            }
        }
    }

    #[test]
    fn test_sysv_x64_lea_and_struct_field_recovery() {
        let img = Arc::new(BinaryImage {
            file_name: "synth_x64.elf".to_string(),
            format: BinaryFormat::Elf64,
            arch: Architecture::X86_64,
            is_64bit: true,
            little_endian: true,
            ..BinaryImage::default()
        });
        let insns = vec![
            mk_insn(0x2000, "push", "rbp", InsnKind::DataTransfer),
            mk_insn(0x2001, "mov", "rbp, rsp", InsnKind::DataTransfer),
            mk_insn(0x2004, "mov", "eax, dword ptr [rdi + 0x8]", InsnKind::DataTransfer),
            mk_insn(0x2007, "add", "eax, esi", InsnKind::Arithmetic),
            mk_insn(0x2009, "mov", "dword ptr [rdi + 0x8], eax", InsnKind::DataTransfer),
            mk_insn(0x200C, "pop", "rbp", InsnKind::DataTransfer),
            mk_insn(0x200D, "ret", "", InsnKind::Return),
        ];
        let mut analysis = AnalysisResult {
            image: img,
            ..AnalysisResult::default()
        };
        analysis.functions.push(FunctionInfo {
            va: 0x2000,
            end_va: 0x2010,
            size: 0x10,
            name: "add_hp".to_string(),
            is_export: true,
            is_import_stub: false,
            source: FunctionSource::Export,
            insn_count: insns.len(),
            block_count: 1,
            cyclomatic_complexity: 1,
            callers: Vec::new(),
            callees: Vec::new(),
            string_refs: Vec::new(),
            demangled_name: None,
            calling_convention: CallingConvention::SysVAmd64,
            prototype: None,
            stack_frame: StackFrameInfo::default(),
            is_thunk: false,
            thunk_target: None,
            library_match: None,
        });
        analysis.func_index_by_va.insert(0x2000, 0);
        analysis.disasm_by_func.insert(0x2000, insns);

        let mut ann = ProjectAnnotations::default();
        ann.types_db
            .parse_and_add_c_decl("struct Player { uint64_t id; int32_t health; };")
            .expect("define Player struct");
        ann.set_var_type(0x2000, "a1", "Player*");
        ann.set_var_rename(0x2000, "a1", "player");
        ann.set_var_rename(0x2000, "a2", "delta");

        let decomp = decompile_function(&analysis, 0x2000, &ann);
        let text: String = decomp
            .lines
            .iter()
            .map(|l| l.plain.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        assert!(!decomp.signature.contains("__fastcall"), "SysV had __fastcall: {}", decomp.signature);
        assert!(decomp.signature.contains("player"), "renamed param missing: {}", decomp.signature);
        assert!(decomp.signature.contains("delta"), "renamed param missing: {}", decomp.signature);
        assert!(text.contains("player->health"), "expected struct field recovery:\n{text}");
    }

    #[test]
    fn test_decompile_aarch64_libanogs() {
        let path = Path::new(r"C:\Users\Abhi\Coding\projects\lib\libanogs.so");
        if !path.exists() {
            return;
        }
        let img = Arc::new(load_binary(path).expect("load libanogs.so"));
        let analysis = analyze_binary(img, None).expect("analyze libanogs.so");
        assert!(analysis.functions.len() >= 17051);

        let mut ann = ProjectAnnotations::default();
        let sample_func = analysis
            .functions
            .iter()
            .find(|f| f.name == "AnoSDKInit")
            .or_else(|| analysis.functions.iter().find(|f| f.block_count >= 3))
            .expect("find sample function");

        ann.renames
            .insert(sample_func.va, "renamed_test_fn".to_string());
        ann.comments
            .insert(sample_func.va, "test_fn_comment".to_string());

        let decomp = decompile_function(&analysis, sample_func.va, &ann);
        assert_eq!(decomp.name, "renamed_test_fn");
        assert!(decomp.signature.contains("renamed_test_fn"));
        assert!(!decomp.signature.contains("__fastcall"));
        assert!(decomp.lines.len() >= 3);
        let full_text: String = decomp
            .lines
            .iter()
            .map(|l| l.plain.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(full_text.contains("test_fn_comment"));
        assert!(!full_text.contains("TODO"));
        assert!(!full_text.contains("UNHANDLED"));
        assert!(!full_text.contains("STUB"));

        let out_path = std::env::temp_dir().join("void_reverse_test_libanogs.c");
        let stats = export_all_to_c_file(&analysis, &ann, &out_path, |_, _| {})
            .expect("export libanogs.so");
        assert_eq!(stats.functions_exported, analysis.functions.len());
        assert_eq!(stats.failed_functions, 0);
        assert!(stats.total_lines > 50_000);
        assert!(stats.bytes_written > 1_000_000);
        let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
        if gcc.exists() {
            assert_gcc_syntax_ok(gcc, &out_path, "libanogs.so.c");
        }
        let _ = std::fs::remove_file(&out_path);
    }

    fn assert_gcc_syntax_ok(gcc: &Path, c_path: &Path, label: &str) {
        let output = std::process::Command::new(gcc)
            .args([
                "-fsyntax-only",
                "-w",
                "-Werror=int-conversion",
                "-Werror=incompatible-pointer-types",
                "-Werror=return-type",
                "-Werror=implicit-function-declaration",
            ])
            .arg(c_path)
            .output()
            .expect("run gcc");
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let truncated: String = stderr.chars().take(2000).collect();
            panic!("gcc -fsyntax-only failed on {label}:\n{truncated}");
        }
    }

    #[test]
    fn test_decompile_and_export_x86_64_pe() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/fxc_shim.exe");
        if !path.exists() {
            return;
        }
        let img = Arc::new(load_binary(&path).expect("load fxc_shim.exe"));
        let analysis = analyze_binary(img, None).expect("analyze fxc_shim.exe");
        assert!(!analysis.functions.is_empty());

        let ann = ProjectAnnotations::default();
        let first_va = analysis.functions[0].va;
        let decomp = decompile_function(&analysis, first_va, &ann);
        assert!(decomp.lines.len() >= 3);

        let out_path = std::env::temp_dir().join("void_reverse_test_fxc_shim.c");
        let stats =
            export_all_to_c_file(&analysis, &ann, &out_path, |_, _| {}).expect("export_all_to_c_file");
        assert_eq!(stats.functions_exported, analysis.functions.len());
        assert_eq!(stats.failed_functions, 0);
        assert!(stats.total_lines > 20);
        let content = std::fs::read_to_string(&out_path).expect("read exported .c");
        assert!(content.contains("// Function declarations"));
        assert!(content.contains("// Data declarations"));
        assert!(content.contains("//----- ("));
        assert!(content.contains("__VOID_VARARGS"));
        assert!(!content.contains("#pragma once"));
        let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
        if gcc.exists() {
            assert_gcc_syntax_ok(gcc, &out_path, "fxc_shim.exe.c");
        }
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_pe32_x86_notepad_gcc_syntax() {
        let path = Path::new(r"C:\Windows\SysWOW64\notepad.exe");
        if !path.exists() {
            return;
        }
        let img = Arc::new(load_binary(path).expect("load SysWOW64 notepad.exe"));
        let analysis = analyze_binary(img, None).expect("analyze notepad.exe");
        let out_path = std::env::temp_dir().join("void_reverse_test_notepad_x86.c");
        let stats = export_all_to_c_file(&analysis, &ProjectAnnotations::default(), &out_path, |_, _| {})
            .expect("export notepad.exe");
        assert_eq!(stats.failed_functions, 0);
        let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
        if gcc.exists() {
            assert_gcc_syntax_ok(gcc, &out_path, "notepad.exe.c");
        }
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    #[ignore = "44MB libil2cpp.so full streaming stress test; run explicitly with -- --ignored"]
    fn test_streaming_export_libil2cpp_44mb_stress() {
        let path = Path::new(r"C:\Users\Abhi\Coding\projects\void\helper\lioslibs\libil2cpp.so");
        if !path.exists() {
            return;
        }
        let img = Arc::new(load_binary(path).expect("load libil2cpp.so"));
        let analysis = analyze_binary(img, None).expect("analyze libil2cpp.so");
        assert!(
            analysis.functions.len() >= 50_000,
            "expected >= 50k functions in libil2cpp.so, got {}",
            analysis.functions.len()
        );
        let out_path = std::env::temp_dir().join("void_reverse_stress_libil2cpp.so.c");
        let stats = export_all_to_c_file(&analysis, &ProjectAnnotations::default(), &out_path, |_, _| {})
            .expect("streaming export_all_to_c_file(libil2cpp.so)");
        println!(
            "[libil2cpp.so] funcs={} failed={} lines={} bytes={} ({:.1} MB) elapsed={}ms",
            stats.functions_exported,
            stats.failed_functions,
            stats.total_lines,
            stats.bytes_written,
            stats.bytes_written as f64 / (1024.0 * 1024.0),
            stats.elapsed_ms
        );
        assert_eq!(stats.functions_exported, analysis.functions.len());
        assert_eq!(stats.failed_functions, 0, "expected 0 per-function panics on libil2cpp.so");
        assert!(stats.bytes_written > 10_000_000);
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_decompile_edge_cases_no_panic() {
        let empty_img = Arc::new(BinaryImage {
            file_name: "empty.bin".to_string(),
            format: BinaryFormat::Unknown,
            arch: Architecture::AArch64,
            is_64bit: true,
            little_endian: true,
            ..BinaryImage::default()
        });
        let analysis = AnalysisResult {
            image: empty_img,
            ..AnalysisResult::default()
        };
        let ann = ProjectAnnotations::default();
        let decomp = decompile_function(&analysis, 0xDEAD_BEEF, &ann);
        assert!(!decomp.warnings.is_empty());

        let mut blocks = Vec::with_capacity(2000);
        for id in 0..2000usize {
            let succs = if id + 1 < 2000 {
                vec![(id + 1, EdgeKind::Unconditional)]
            } else {
                Vec::new()
            };
            let preds = if id > 0 { vec![id - 1] } else { Vec::new() };
            blocks.push(LiftedBlock {
                id,
                start_va: 0x1000 + (id as u64) * 4,
                end_va: 0x1004 + (id as u64) * 4,
                stmts: Vec::new(),
                succs,
                preds,
                branch_cond: None,
                branch_vas: Vec::new(),
                true_target: None,
                false_target: None,
                uncond_target: if id + 1 < 2000 { Some(id + 1) } else { None },
                switch_expr: None,
                switch_cases: Vec::new(),
                switch_default: None,
            });
        }
        let huge = LiftedFunction {
            va: 0x1000,
            name: "huge_chain".to_string(),
            format: BinaryFormat::Elf64,
            abi: AbiConv::Aapcs64,
            return_type: "void".to_string(),
            params: Vec::new(),
            locals: Vec::new(),
            blocks,
            warnings: Vec::new(),
            is_noreturn: false,
        };
        let _structured = structure_cfg(&huge);
    }
}
