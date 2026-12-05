pub mod emit;
pub mod ir;
pub mod structurer;

use crate::core::types::{AnalysisResult, ProjectAnnotations};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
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
}

impl DecompiledToken {
    pub fn new(text: impl Into<String>, kind: DecompiledTokenKind, target_va: Option<u64>) -> Self {
        Self {
            text: text.into(),
            kind,
            target_va,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecompiledLine {
    pub line_no: usize,
    pub source_va: Option<u64>,
    pub indent: u8,
    pub tokens: Vec<DecompiledToken>,
    pub plain: String,
}

#[derive(Debug, Clone)]
pub struct DecompiledFunction {
    pub va: u64,
    pub name: String,
    pub signature: String,
    pub lines: Vec<DecompiledLine>,
    pub va_to_line: FxHashMap<u64, usize>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ExportStats {
    pub output_path: String,
    pub functions_exported: usize,
    pub declarations_count: usize,
    pub strings_exported: usize,
    pub total_lines: usize,
    pub elapsed_ms: u64,
}

pub fn decompile_function(
    analysis: &AnalysisResult,
    func_va: u64,
    annotations: &ProjectAnnotations,
) -> DecompiledFunction {
    let lifted = ir::lift_function(analysis, func_va, annotations);
    let structured = structurer::structure_cfg(&lifted);
    emit::emit_function(analysis, &lifted, &structured, annotations)
}

pub fn decompile_function_with_lookup(
    analysis: &AnalysisResult,
    func_va: u64,
    annotations: &ProjectAnnotations,
    lookup: &ir::SymbolLookup,
) -> DecompiledFunction {
    let lifted = ir::lift_function_with_lookup(analysis, func_va, annotations, lookup);
    let structured = structurer::structure_cfg(&lifted);
    emit::emit_function(analysis, &lifted, &structured, annotations)
}

pub fn export_all_to_c(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    out_path: &Path,
    progress: impl Fn(f32, &str) + Sync,
) -> anyhow::Result<ExportStats> {
    use rustc_hash::FxHashSet;

    let start = Instant::now();
    let total_funcs = analysis.functions.len();
    progress(0.02, "Preparing declarations...");

    let lookup = ir::SymbolLookup::build(analysis, annotations);
    let header = emit::emit_file_header(analysis, annotations);

    progress(0.10, &format!("Lifting {} functions across threads...", total_funcs));

    let lifted_funcs: Vec<ir::LiftedFunction> = analysis
        .functions
        .par_iter()
        .map(|f| ir::lift_function_with_lookup(analysis, f.va, annotations, &lookup))
        .collect();

    let mut arity_map: FxHashMap<u64, usize> = FxHashMap::default();
    arity_map.reserve(lifted_funcs.len());
    for lf in &lifted_funcs {
        arity_map.insert(lf.va, lf.params.len());
    }

    progress(0.45, &format!("Structuring and emitting {} functions...", total_funcs));

    let done_count = AtomicUsize::new(0);
    let step = (total_funcs / 50).max(1);

    let func_items: Vec<(u64, String, String, String, usize, Vec<String>, Vec<String>, Vec<String>)> = lifted_funcs
        .par_iter()
        .map(|lf| {
            let structured = structurer::structure_cfg(lf);
            let decomp = emit::emit_function_with_arity(analysis, lf, &structured, annotations, Some(&arity_map));
            let cname = sanitize_c_ident(&decomp.name);
            let mut buf = String::with_capacity(decomp.lines.len() * 48 + 128);
            buf.push_str(&format!("\n//----- ({:016X}) ----------------------------------------------------\n", lf.va));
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
                        DecompiledTokenKind::Variable if tok.text.starts_with("cond_") => {
                            conds.push(tok.text.clone());
                        }
                        _ => {}
                    }
                }
            }
            let finished = done_count.fetch_add(1, Ordering::Relaxed) + 1;
            if finished % step == 0 || finished == total_funcs {
                let pct = 0.45 + 0.45 * (finished as f32 / total_funcs.max(1) as f32);
                progress(pct, &format!("Emitted {finished}/{total_funcs} functions"));
            }
            (lf.va, cname, decomp.signature, buf, line_cnt, refs, called, conds)
        })
        .collect();

    // Deduplicate function names across different VAs and collect referenced globals/conds
    let mut seen_fn_names: FxHashSet<String> = FxHashSet::default();
    let mut func_sigs: Vec<(u64, String, String)> = Vec::with_capacity(func_items.len());
    let mut final_blocks: Vec<(String, usize)> = Vec::with_capacity(func_items.len());
    let mut referenced_globals: FxHashSet<String> = FxHashSet::default();
    let mut called_names: FxHashSet<String> = FxHashSet::default();
    let mut referenced_conds: FxHashSet<String> = FxHashSet::default();

    for (_, _, _, _, _, _, called, _) in &func_items {
        for c in called {
            called_names.insert(c.clone());
        }
    }

    for (va, cname, sig, mut buf, line_cnt, refs, _, conds) in func_items {
        let (unique_cname, mut unique_sig) = if seen_fn_names.insert(cname.clone()) {
            (cname, sig)
        } else {
            let disambig = format!("{cname}_{va:X}");
            let new_sig = sig.replacen(&format!("{cname}("), &format!("{disambig}("), 1);
            buf = buf.replacen(&format!("{cname}("), &format!("{disambig}("), 1);
            seen_fn_names.insert(disambig.clone());
            (disambig, new_sig)
        };
        if unique_sig.starts_with("void ") && called_names.contains(&unique_cname) {
            unique_sig = unique_sig.replacen("void ", "__int64 ", 1);
            buf = buf.replacen("void ", "__int64 ", 1);
        }
        func_sigs.push((va, unique_cname, unique_sig));
        final_blocks.push((buf, line_cnt));
        for r in refs {
            referenced_globals.insert(r);
        }
        for c in conds {
            referenced_conds.insert(c);
        }
    }
    for (_, cname, _) in &func_sigs {
        referenced_globals.remove(cname);
    }
    for imp in &analysis.image.imports {
        if !imp.name.is_empty() {
            referenced_globals.remove(&sanitize_c_ident(&imp.name));
        }
    }

    let (decls, data_decls) = emit::emit_declarations_and_data(
        analysis,
        annotations,
        &func_sigs,
        &called_names,
        &referenced_globals,
        &referenced_conds,
    );

    progress(0.92, "Writing .c output file...");

    let file = File::create(out_path)?;
    let mut writer = BufWriter::with_capacity(1024 * 1024, file);
    let mut total_lines = 0usize;

    for chunk in [&header, &decls, &data_decls] {
        writer.write_all(chunk.as_bytes())?;
        total_lines += chunk.bytes().filter(|&b| b == b'\n').count();
    }

    for (block, lines) in &final_blocks {
        writer.write_all(block.as_bytes())?;
        total_lines += *lines;
    }
    writer.flush()?;

    progress(1.0, "Export complete");

    Ok(ExportStats {
        output_path: out_path.display().to_string(),
        functions_exported: total_funcs,
        declarations_count: total_funcs,
        strings_exported: analysis.strings.len(),
        total_lines,
        elapsed_ms: start.elapsed().as_millis() as u64,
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
        "_errno" | "errno" | "stdin" | "stdout" | "stderr" | "NULL" | "EOF" | "main"
            | "int" | "char" | "void" | "return" | "if" | "else" | "while" | "for"
            | "do" | "switch" | "case" | "default" | "break" | "continue" | "goto"
            | "sizeof" | "typedef" | "struct" | "union" | "enum" | "const" | "static"
            | "extern" | "inline" | "restrict" | "volatile" | "signed" | "unsigned"
            | "short" | "long" | "float" | "double" | "auto" | "register"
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

    #[test]
    fn test_decompile_aarch64_libanogs() {
        let path = Path::new(r"C:\Users\Abhi\Coding\projects\lib\libanogs.so");
        if !path.exists() {
            return;
        }
        let img = std::sync::Arc::new(load_binary(path).expect("load libanogs.so"));
        let analysis = analyze_binary(img, None).expect("analyze libanogs.so");
        assert!(analysis.functions.len() >= 17051);

        let mut ann = ProjectAnnotations::default();
        let sample_func = analysis
            .functions
            .iter()
            .find(|f| f.name == "AnoSDKInit")
            .or_else(|| analysis.functions.iter().find(|f| f.block_count >= 3))
            .expect("find sample function");

        ann.renames.insert(sample_func.va, "renamed_test_fn".to_string());
        ann.comments.insert(sample_func.va, "test_fn_comment".to_string());

        let decomp = decompile_function(&analysis, sample_func.va, &ann);
        assert_eq!(decomp.name, "renamed_test_fn");
        assert!(decomp.signature.contains("renamed_test_fn"));
        assert!(decomp.lines.len() >= 3);
        let full_text: String = decomp.lines.iter().map(|l| l.plain.as_str()).collect::<Vec<_>>().join("\n");
        assert!(full_text.contains("test_fn_comment"));
        assert!(!full_text.contains("TODO"));
        assert!(!full_text.contains("UNHANDLED"));
        assert!(!full_text.contains("STUB"));

        // Print first 25 lines of AnoSDKInit for verification
        if let Some(ano) = analysis.functions.iter().find(|f| f.name == "AnoSDKInit") {
            let ano_decomp = decompile_function(&analysis, ano.va, &ProjectAnnotations::default());
            for l in ano_decomp.lines.iter().take(25) {
                println!("ANOSDKINIT: {}", l.plain);
            }
        }

        let out_path = std::env::temp_dir().join("void_reverse_test_libanogs.c");
        let stats = export_all_to_c(&analysis, &ann, &out_path, |_, _| {}).expect("export libanogs.so");
        assert_eq!(stats.functions_exported, analysis.functions.len());
        assert!(stats.total_lines > 100_000);
        let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
        if gcc.exists() {
            let status = std::process::Command::new(gcc)
                .args(["-fsyntax-only", "-w", &out_path.to_string_lossy()])
                .status()
                .expect("run gcc");
            assert!(status.success(), "gcc -fsyntax-only failed on libanogs.so.c");
        }
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_decompile_and_export_x86_64_pe() {
        let path = Path::new(r"C:\Users\Abhi\Coding\projects\Void-Reverse\tools\fxc_shim.exe");
        if !path.exists() {
            return;
        }
        let img = std::sync::Arc::new(load_binary(path).expect("load fxc_shim.exe"));
        let analysis = analyze_binary(img, None).expect("analyze fxc_shim.exe");
        assert!(!analysis.functions.is_empty());

        let ann = ProjectAnnotations::default();
        let first_va = analysis.functions[0].va;
        let decomp = decompile_function(&analysis, first_va, &ann);
        assert!(decomp.lines.len() >= 3);

        let out_path = std::env::temp_dir().join("void_reverse_test_fxc_shim.c");
        let stats = export_all_to_c(&analysis, &ann, &out_path, |_, _| {}).expect("export_all_to_c");
        assert_eq!(stats.functions_exported, analysis.functions.len());
        assert!(stats.total_lines > 20);
        let content = std::fs::read_to_string(&out_path).expect("read exported .c");
        assert!(content.contains("// Function declarations"));
        assert!(content.contains("// Data declarations"));
        assert!(content.contains("//----- ("));
        let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
        if gcc.exists() {
            let status = std::process::Command::new(gcc)
                .args(["-fsyntax-only", "-w", &out_path.to_string_lossy()])
                .status()
                .expect("run gcc");
            assert!(status.success(), "gcc -fsyntax-only failed on fxc_shim.exe.c");
        }
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn test_decompile_edge_cases_no_panic() {
        use crate::core::types::*;
        use crate::decompiler::ir::{LiftedBlock, LiftedFunction};
        use crate::decompiler::structurer::structure_cfg;
        use std::sync::Arc;

        // 1. Missing function VA on empty image
        let empty_img = Arc::new(BinaryImage {
            path: String::new(),
            file_name: "empty.bin".to_string(),
            file_size: 0,
            format: BinaryFormat::Unknown,
            arch: Architecture::AArch64,
            is_64bit: true,
            little_endian: true,
            entry_point: 0,
            image_base: 0,
            data: Arc::new(Vec::new()),
            sections: Vec::new(),
            segments: Vec::new(),
            symbols: Vec::new(),
            exports: Vec::new(),
            imports: Vec::new(),
            plt_stubs: Vec::new(),
            init_array: Vec::new(),
            fini_array: Vec::new(),
            security: SecurityFlags::default(),
            overall_entropy: 0.0,
            build_id: None,
        });
        let analysis = AnalysisResult {
            image: empty_img,
            functions: Vec::new(),
            func_index_by_va: FxHashMap::default(),
            cfgs: FxHashMap::default(),
            disasm_by_func: FxHashMap::default(),
            xrefs_to: FxHashMap::default(),
            xrefs_from: FxHashMap::default(),
            strings: Vec::new(),
            string_by_va: FxHashMap::default(),
            analysis_time_ms: 0,
            logs: Vec::new(),
        };
        let ann = ProjectAnnotations::default();
        let decomp = decompile_function(&analysis, 0xDEAD_BEEF, &ann);
        assert!(!decomp.warnings.is_empty());

        // 2. Pathological 2,000-block linear CFG chain (must not stack overflow)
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
                true_target: None,
                false_target: None,
                uncond_target: if id + 1 < 2000 { Some(id + 1) } else { None },
            });
        }
        let huge = LiftedFunction {
            va: 0x1000,
            name: "huge_chain".to_string(),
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
