mod common;

use std::path::Path;
use std::sync::Arc;
use void_reverse::core::analyzer::analyze_binary;
use void_reverse::core::loader::{load_binary, load_binary_from_bytes};
use void_reverse::core::types::ProjectAnnotations;
use void_reverse::decompiler::{decompile_function, export_all_to_c};

fn full_plain(lines: &[void_reverse::decompiler::DecompiledLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn test_aarch64_decompiler_abi_movk_folding_adrp_and_sync() {
    let bytes = common::build_synthetic_elf64_aarch64();
    let img = Arc::new(load_binary_from_bytes("decomp_a64.so", bytes).expect("load synth a64"));
    let analysis = analyze_binary(img, None).expect("analyze synth a64");
    let decomp = decompile_function(&analysis, 0x1000, &ProjectAnnotations::default());
    let text = full_plain(&decomp.lines);

    // 1. NEVER emit __fastcall on AArch64!
    assert!(
        !text.contains("__fastcall"),
        "AArch64 decompilation MUST NOT emit __fastcall:\n{text}"
    );
    assert!(
        !decomp.signature.contains("__fastcall"),
        "AArch64 signature MUST NOT emit __fastcall: {}",
        decomp.signature
    );

    // 2. mov + movk constant folding: 0xEA5DA319 must be folded and initial 0xA319 dead store eliminated!
    let lower = text.to_ascii_lowercase();
    assert!(
        lower.contains("ea5da319"),
        "expected folded 0xEA5DA319 constant in AArch64 output:\n{text}"
    );
    assert!(
        !lower.contains("= 0xa319;"),
        "dead initial mov 0xA319 store must be eliminated after movk fold:\n{text}"
    );

    // 3. Prologue/epilogue callee-saved registers (x29/x30/sp frame setup) must NOT pollute locals!
    assert!(
        !text.contains("// x29") && !text.contains("// x30"),
        "prologue frame registers x29/x30 must not appear as local vars:\n{text}"
    );

    // 4. Zero empty semicolon lines `;`
    for line in &decomp.lines {
        assert_ne!(
            line.plain.trim(),
            ";",
            "decompiler emitted empty semicolon statement on line {}:\n{text}",
            line.line_no
        );
    }

    // 5. Bidirectional VA <-> C-line sync indices must be 0-based and consistent
    assert_eq!(decomp.line_to_vas.len(), decomp.lines.len());
    for (&va, &line_idx) in &decomp.va_to_line {
        assert!(
            line_idx < decomp.lines.len(),
            "va_to_line[0x{va:x}] = {line_idx} out of bounds (lines={})",
            decomp.lines.len()
        );
        assert!(
            decomp.lines_for_va(va).contains(&line_idx),
            "va_to_lines[0x{va:x}] missing {line_idx}"
        );
        assert!(
            decomp.vas_for_line(line_idx).contains(&va),
            "line_to_vas[{line_idx}] missing 0x{va:x}"
        );
    }

    // 6. No leading whitespace double-indentation tokens on indented lines
    for line in &decomp.lines {
        if line.indent > 0 {
            if let Some(first) = line.tokens.first() {
                assert!(
                    !first.text.starts_with("  "),
                    "line {} has indent={} AND leading whitespace token {:?} (double-indent bug!)",
                    line.line_no,
                    line.indent,
                    first.text
                );
            }
        }
    }
}

#[test]
fn test_x86_64_sysv_decompiler_abi_and_string_folding() {
    let bytes = common::build_synthetic_elf64_x86_64();
    let img = Arc::new(load_binary_from_bytes("decomp_x64.so", bytes).expect("load synth x64"));
    let analysis = analyze_binary(img, None).expect("analyze synth x64");
    let decomp = decompile_function(&analysis, 0x1000, &ProjectAnnotations::default());
    let text = full_plain(&decomp.lines);

    assert!(
        !text.contains("__fastcall"),
        "ELF64 SysV x86_64 must NOT emit __fastcall:\n{text}"
    );
    assert!(
        text.contains("if (") || text.contains("leaf_x64"),
        "expected structured branch or leaf_x64 call:\n{text}"
    );
    assert!(
        text.contains("leaf_x64"),
        "expected call to leaf_x64:\n{text}"
    );
    for line in &decomp.lines {
        assert_ne!(line.plain.trim(), ";", "empty semicolon emitted:\n{text}");
    }
}

#[test]
fn test_gcc_pe64_decompiler_loops_branches_switches_and_user_annotations() {
    let Some(exe_path) = common::compile_synthetic_pe64_with_gcc("decomp_gt") else {
        return;
    };
    let img = Arc::new(load_binary(&exe_path).expect("load gcc fixture"));
    let analysis = analyze_binary(img, None).expect("analyze gcc fixture");

    // 1. branch_fn -> structured if + helper_scale call
    if let Some(bf) = analysis.functions.iter().find(|f| f.name == "branch_fn") {
        let d = decompile_function(&analysis, bf.va, &ProjectAnnotations::default());
        let txt = full_plain(&d.lines);
        assert!(txt.contains("if ("), "branch_fn missing `if (`:\n{txt}");
        assert!(
            txt.contains("helper_scale"),
            "branch_fn missing `helper_scale` call:\n{txt}"
        );
    }

    // 2. loop_sum -> structured loop (`while` / `for` / `do`)
    if let Some(lf) = analysis.functions.iter().find(|f| f.name == "loop_sum") {
        let d = decompile_function(&analysis, lf.va, &ProjectAnnotations::default());
        let txt = full_plain(&d.lines);
        assert!(
            txt.contains("while") || txt.contains("for (") || txt.contains("do"),
            "loop_sum must recover a structured loop:\n{txt}"
        );
    }

    // 3. switch_dispatch -> structured branching / switch cases
    if let Some(sf) = analysis.functions.iter().find(|f| f.name == "switch_dispatch") {
        let d = decompile_function(&analysis, sf.va, &ProjectAnnotations::default());
        let txt = full_plain(&d.lines);
        assert!(
            txt.contains("switch") || txt.contains("if ("),
            "switch_dispatch must recover switch or structured if/else chain:\n{txt}"
        );
        assert!(
            txt.contains("helper_scale"),
            "switch_dispatch missing helper_scale call:\n{txt}"
        );
    }

    // 4. struct_reader with user-defined Packet struct + prototype + var rename!
    if let Some(rf) = analysis.functions.iter().find(|f| f.name == "struct_reader") {
        let mut ann = ProjectAnnotations::default();
        ann.types_db
            .parse_and_add_c_decl(
                "struct Packet { int32_t kind; int32_t flags; uint64_t value; const char* label; };",
            )
            .expect("define Packet");
        ann.set_func_prototype(rf.va, "uint64_t struct_reader(Packet* pkt)");
        ann.set_var_rename(rf.va, "a1", "pkt");
        ann.set_var_type(rf.va, "pkt", "Packet*");

        let d = decompile_function(&analysis, rf.va, &ann);
        let txt = full_plain(&d.lines);
        assert!(
            txt.contains("Packet*") && txt.contains("pkt"),
            "user prototype/var rename/type must appear in decompiled output:\n{txt}"
        );
    }

    // 5. Full export_all_to_c must pass `gcc -fsyntax-only` cleanly!
    let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
    if gcc.exists() {
        let out_c = std::env::temp_dir().join("void_reverse_qa_gcc_gt.c");
        export_all_to_c(&analysis, &ProjectAnnotations::default(), &out_c, |_, _| {})
            .expect("export_all_to_c");
        let output = std::process::Command::new(gcc)
            .args(["-fsyntax-only", "-w"])
            .arg(&out_c)
            .output()
            .expect("run gcc -fsyntax-only");
        assert!(
            output.status.success(),
            "gcc -fsyntax-only failed on generated C:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = std::fs::remove_file(&out_c);
    }

    let _ = std::fs::remove_file(&exe_path);
}

#[test]
fn test_real_libanogs_anosdkinit_decompiler_quality() {
    let path_buf = [
        r"C:\Users\Abhi\Coding\projects\void\helper\lioslibs\libanogs.so",
        r"C:\Users\Abhi\Coding\projects\lib\libanogs.so",
    ]
    .iter()
    .map(Path::new)
    .find(|p| p.exists())
    .map(|p| p.to_path_buf());
    let Some(path) = path_buf else {
        return;
    };
    let img = Arc::new(load_binary(&path).expect("load libanogs.so"));
    let analysis = analyze_binary(img.clone(), None).expect("analyze libanogs.so");
    let target = img
        .exports
        .iter()
        .find(|e| e.name.contains("AnoSDKInit"))
        .expect("AnoSDKInit export");

    let decomp = decompile_function(&analysis, target.va, &ProjectAnnotations::default());
    let text = full_plain(&decomp.lines);

    assert!(
        !text.contains("__fastcall"),
        "AnoSDKInit on AArch64 MUST NOT contain __fastcall!"
    );
    assert!(
        !text.contains("// x29") && !text.contains("// x30"),
        "AnoSDKInit must strip callee-saved prologue registers x29/x30"
    );
    let lower = text.to_ascii_lowercase();
    assert!(
        !lower.contains("= 0xa319;\n") && !lower.contains("= 0x6935;\n"),
        "AnoSDKInit must fold mov+movk pairs without emitting dead initial mov stores"
    );
    for line in &decomp.lines {
        assert_ne!(line.plain.trim(), ";", "empty semicolon in AnoSDKInit");
    }
    assert!(
        !decomp.va_to_lines.is_empty() && !decomp.line_to_vas.is_empty(),
        "bidirectional sync maps must be populated on AnoSDKInit"
    );
}

#[test]
fn test_x64_segment_intrinsic_and_rep_stos_lifting() {
    let fxc_buf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fxc_shim.exe");
    let fxc_path = fxc_buf.as_path();
    let img = Arc::new(load_binary(fxc_path).expect("load fxc_shim.exe"));
    let analysis = analyze_binary(img, None).expect("analyze fxc_shim.exe");
    let startup = analysis
        .functions
        .iter()
        .find(|f| f.name == "__tmainCRTStartup")
        .expect("__tmainCRTStartup in fxc_shim.exe");
    let decomp = decompile_function(&analysis, startup.va, &ProjectAnnotations::default());
    let text = full_plain(&decomp.lines);

    assert!(
        text.contains("__readgsqword"),
        "gs:[0x30] must lift to __readgsqword intrinsic, not raw NULL deref:\n{text}"
    );
    assert!(
        !text.contains("*(_QWORD *)(0x30uLL)"),
        "gs:[0x30] must NOT emit raw *(_QWORD *)(0x30uLL):\n{text}"
    );
    assert!(
        text.contains("memset("),
        "rep stosq in __tmainCRTStartup must lift to memset(...):\n{text}"
    );
}
