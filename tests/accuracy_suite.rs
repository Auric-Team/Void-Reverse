use rustc_hash::FxHashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use void_reverse::core::analyzer::{analyze_binary, scan_aob};
use void_reverse::core::loader::load_binary;
use void_reverse::core::project::{export_patched_binary, load_project, save_project};
use void_reverse::core::types::{
    Architecture, BinaryFormat, BytePatch, ProjectAnnotations, XrefKind,
};
use void_reverse::decompiler::{decompile_function, export_all_to_c, export_all_to_c_file};

fn resolve_test_lib(name: &str) -> Option<std::path::PathBuf> {
    for dir in [
        r"C:\Users\Abhi\Coding\projects\void\helper\lioslibs",
        r"C:\Users\Abhi\Coding\projects\lib",
    ] {
        let p = Path::new(dir).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

#[test]
fn test_elf64_aarch64_libanogs_accuracy() {
    let Some(path_buf) = resolve_test_lib("libanogs.so") else {
        eprintln!("skipping libanogs.so test: file not found");
        return;
    };
    let path = path_buf.as_path();

    let image = Arc::new(load_binary(path).expect("load_binary(libanogs.so)"));
    assert_eq!(image.format, BinaryFormat::Elf64);
    assert_eq!(image.arch, Architecture::AArch64);
    assert!(
        image.exports.len() >= 21,
        "expected >= 21 exports, got {}",
        image.exports.len()
    );
    assert!(
        image.imports.len() >= 210,
        "expected >= 210 imports, got {}",
        image.imports.len()
    );

    let rodata = image
        .sections
        .iter()
        .find(|s| s.name == ".rodata")
        .expect(".rodata section");
    assert!(
        (7.70..=7.95).contains(&rodata.entropy),
        "expected .rodata entropy ~7.836, got {:.4}",
        rodata.entropy
    );

    let t0 = Instant::now();
    let analysis = analyze_binary(image.clone(), None).expect("analyze_binary(libanogs.so)");
    let elapsed_ms = t0.elapsed().as_millis();
    println!(
        "[libanogs.so] functions={}, strings={}, xrefs_to={}, elapsed={} ms",
        analysis.functions.len(),
        analysis.strings.len(),
        analysis.xrefs_to.len(),
        elapsed_ms
    );

    assert!(
        analysis.functions.len() >= 17051,
        "expected >= 17051 functions, got {}",
        analysis.functions.len()
    );
    assert!(
        !analysis.disasm_by_func.is_empty(),
        "disasm_by_func must not be empty"
    );
    assert!(!analysis.cfgs.is_empty(), "cfgs must not be empty");
    assert!(!analysis.xrefs_to.is_empty(), "xrefs_to must not be empty");
    assert!(!analysis.strings.is_empty(), "strings must not be empty");

    // Verify at least one Code xref and one String/Data xref exist
    let mut has_call_xref = false;
    let mut has_data_or_str_xref = false;
    for entries in analysis.xrefs_to.values() {
        for x in entries {
            match x.kind {
                XrefKind::Call => has_call_xref = true,
                XrefKind::StringRef | XrefKind::AddressLoad | XrefKind::DataRead => {
                    has_data_or_str_xref = true
                }
                _ => {}
            }
        }
        if has_call_xref && has_data_or_str_xref {
            break;
        }
    }
    assert!(has_call_xref, "expected Call xrefs in libanogs.so");
    assert!(
        has_data_or_str_xref,
        "expected String/Data xrefs in libanogs.so"
    );

    // Wildcard AOB scan: STP X29, X30, [SP, #...]
    let aob_matches = scan_aob(&image, Some(&analysis), "FD 7B ?? A9").expect("scan_aob");
    assert!(
        !aob_matches.is_empty(),
        "expected wildcard AOB matches for FD 7B ?? A9"
    );
    assert!(
        aob_matches.iter().any(|m| m.section == ".text"),
        "expected AOB match inside .text"
    );

    // Decompile an exported function (AnoSDKInit or first export)
    let target_export = image
        .exports
        .iter()
        .find(|e| e.name.contains("AnoSDKInit"))
        .or_else(|| image.exports.first())
        .expect("at least one export");
    let annotations = ProjectAnnotations::default();
    let decomp = decompile_function(&analysis, target_export.va, &annotations);
    assert!(
        !decomp.lines.is_empty(),
        "decompiled function lines must not be empty"
    );
    let full_text: String = decomp
        .lines
        .iter()
        .map(|l| l.plain.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in ["TODO", "FIXME", "STUB", "UNHANDLED"] {
        assert!(
            !full_text.contains(forbidden),
            "decompiled output contained forbidden placeholder {}",
            forbidden
        );
    }

    // Batch .c export
    let out_c = std::env::temp_dir().join("void_reverse_test_libanogs.so.c");
    let stats = export_all_to_c(&analysis, &annotations, &out_c, |_, _| {})
        .expect("export_all_to_c(libanogs.so)");
    assert!(
        stats.functions_exported >= 17051,
        "expected >= 17051 exported functions, got {}",
        stats.functions_exported
    );
    let head = std::fs::read_to_string(&out_c).expect("read exported .c");
    assert!(head.contains("include <defs.h>"), "missing include <defs.h>");
    assert!(
        head.contains("// Function declarations"),
        "missing // Function declarations"
    );
    assert!(
        head.contains("// Data declarations"),
        "missing // Data declarations"
    );
    let _ = std::fs::remove_file(&out_c);
}

#[test]
fn test_large_binary_stress_libil2cpp() {
    let Some(path_buf) = resolve_test_lib("libil2cpp.so") else {
        eprintln!("skipping libil2cpp.so stress test: file not found");
        return;
    };
    let path = path_buf.as_path();

    let image = Arc::new(load_binary(path).expect("load_binary(libil2cpp.so)"));
    assert_eq!(image.format, BinaryFormat::Elf64);
    assert_eq!(image.arch, Architecture::AArch64);

    let t0 = Instant::now();
    let analysis = analyze_binary(image, None).expect("analyze_binary(libil2cpp.so)");
    let elapsed_ms = t0.elapsed().as_millis();
    println!(
        "[libil2cpp.so] functions={}, strings={}, xrefs_to={}, elapsed={} ms",
        analysis.functions.len(),
        analysis.strings.len(),
        analysis.xrefs_to.len(),
        elapsed_ms
    );

    assert!(
        analysis.functions.len() > 10_000,
        "expected > 10,000 functions in libil2cpp.so, got {}",
        analysis.functions.len()
    );
    assert!(
        analysis.strings.len() > 1_000,
        "expected > 1,000 strings in libil2cpp.so, got {}",
        analysis.strings.len()
    );

    // End-to-end streaming export_all_to_c_file stress test on 44.3 MB libil2cpp.so (0 panics)
    let out_c = std::env::temp_dir().join("void_reverse_qa_libil2cpp_stream.c");
    let t1 = Instant::now();
    let stats = export_all_to_c_file(&analysis, &ProjectAnnotations::default(), &out_c, |_, _| {})
        .expect("export_all_to_c_file(libil2cpp.so)");
    println!(
        "[libil2cpp.so export] funcs={}, failed={}, lines={}, bytes={}, elapsed={} ms",
        stats.functions_exported,
        stats.failed_functions,
        stats.total_lines,
        stats.bytes_written,
        t1.elapsed().as_millis()
    );
    assert_eq!(stats.failed_functions, 0, "libil2cpp.so export must have 0 failed functions");
    assert_eq!(stats.functions_exported, analysis.functions.len());
    assert!(stats.bytes_written > 10_000_000, "expected >10MB C output");
    // Spot-check file header & structure without loading whole 136MB file into RAM
    let mut head_buf = vec![0u8; 4096];
    let mut f = std::fs::File::open(&out_c).expect("open exported libil2cpp.c");
    let n = std::io::Read::read(&mut f, &mut head_buf).expect("read header");
    let head = String::from_utf8_lossy(&head_buf[..n]);
    assert!(head.contains("include <defs.h>"), "missing defs.h header");
    assert!(head.contains("// Function declarations"), "missing Function declarations");
    drop(f);
    let _ = std::fs::remove_file(&out_c);
}

#[test]
fn test_reject_so_c_source_files_gracefully() {
    let real_so_c = Path::new(r"C:\Users\Abhi\Coding\projects\void\helper\libs\libcrashlytics-trampoline.so.c");
    let fallback_path = std::env::temp_dir().join("void_reverse_qa_fake.so.c");
    let target = if real_so_c.exists() {
        real_so_c.to_path_buf()
    } else {
        std::fs::write(&fallback_path, "/* decompiled C file */\nint main(void) { return 0; }\n")
            .expect("write fake .so.c");
        fallback_path.clone()
    };

    let err = load_binary(&target).expect_err(".so.c text file must fail cleanly, never panic");
    let msg = format!("{err:#}").to_ascii_lowercase();
    assert!(
        msg.contains(".so.c") || msg.contains("text") || msg.contains("source") || msg.contains("executable"),
        "expected informative diagnostic for .so.c file, got: {msg}"
    );

    if fallback_path.exists() {
        let _ = std::fs::remove_file(&fallback_path);
    }
}

#[test]
fn test_pe64_x86_64_binaries() {
    let fxc_buf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fxc_shim.exe");
    let fxc_path = fxc_buf.as_path();
    assert!(fxc_path.exists(), "fxc_shim.exe must exist");

    let image = Arc::new(load_binary(fxc_path).expect("load_binary(fxc_shim.exe)"));
    assert_eq!(image.format, BinaryFormat::Pe64);
    assert_eq!(image.arch, Architecture::X86_64);
    assert!(!image.sections.is_empty(), "PE sections must not be empty");
    assert!(!image.imports.is_empty(), "PE imports must not be empty");

    let analysis = analyze_binary(image.clone(), None).expect("analyze_binary(fxc_shim.exe)");
    assert!(!analysis.functions.is_empty(), "PE functions must not be empty");
    assert!(
        !analysis.disasm_by_func.is_empty(),
        "PE disassembly must not be empty"
    );

    let first_fn = analysis
        .functions
        .iter()
        .find(|f| !f.is_import_stub && f.size >= 16)
        .unwrap_or(&analysis.functions[0]);
    let decomp = decompile_function(&analysis, first_fn.va, &ProjectAnnotations::default());
    assert!(!decomp.lines.is_empty(), "x86_64 decompilation must not be empty");

    let k32 = Path::new(r"C:\Windows\System32\kernel32.dll");
    if k32.exists() {
        let k32_img = Arc::new(load_binary(k32).expect("load_binary(kernel32.dll)"));
        assert_eq!(k32_img.format, BinaryFormat::Pe64);
        assert_eq!(k32_img.arch, Architecture::X86_64);
        assert!(
            k32_img.exports.len() > 500,
            "expected > 500 exports in kernel32.dll, got {}",
            k32_img.exports.len()
        );
        let k32_analysis = analyze_binary(k32_img, None).expect("analyze_binary(kernel32.dll)");
        assert!(
            k32_analysis.functions.len() > 500,
            "expected > 500 functions in kernel32.dll"
        );
        // Regression (#28): CreateFileW 6-byte IAT thunk `FF 25 .. 00` must NOT be truncated to 5B / `db 0xff`
        if let Some(cfw) = k32_analysis.functions.iter().find(|f| f.name == "CreateFileW") {
            assert!(
                cfw.size >= 6,
                "kernel32 CreateFileW thunk must be >= 6 bytes, got {}",
                cfw.size
            );
            let insns = k32_analysis.disasm_by_func.get(&cfw.va).expect("CreateFileW disasm");
            assert!(
                insns.first().is_some_and(|i| i.mnemonic != "db"),
                "CreateFileW first instruction must decode cleanly (not db), got {:?}",
                insns.first()
            );
        }
    }
}

#[test]
fn test_project_annotations_and_patching() {
    let fxc_buf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fxc_shim.exe");
    let fxc_path = fxc_buf.as_path();
    let image = Arc::new(load_binary(fxc_path).expect("load_binary(fxc_shim.exe)"));
    let analysis = analyze_binary(image.clone(), None).expect("analyze_binary(fxc_shim.exe)");
    let fn_info = analysis
        .functions
        .iter()
        .find(|f| !f.is_import_stub && f.size >= 4 && image.va_to_offset(f.va).is_some())
        .expect("patchable function");

    let orig_bytes = image.read_bytes(fn_info.va, 2).expect("read original bytes").to_vec();
    let patch_bytes = vec![0x90, 0x90]; // NOP NOP

    let mut renames = FxHashMap::default();
    renames.insert(fn_info.va, "qa_renamed_entry".to_string());
    let mut comments = FxHashMap::default();
    comments.insert(fn_info.va, "qa_inline_comment".to_string());

    let proj = ProjectAnnotations {
        binary_path: fxc_path.to_string_lossy().to_string(),
        renames,
        comments,
        bookmarks: vec![fn_info.va],
        patches: vec![BytePatch {
            va: fn_info.va,
            original: orig_bytes.clone(),
            patched: patch_bytes.clone(),
            note: Some("QA NOP patch".to_string()),
        }],
        ..ProjectAnnotations::default()
    };

    let proj_path = std::env::temp_dir().join("void_reverse_qa_test.voidproj");
    save_project(&proj_path, &proj).expect("save_project");
    let loaded = load_project(&proj_path).expect("load_project");
    assert_eq!(
        loaded.renames.get(&fn_info.va).map(String::as_str),
        Some("qa_renamed_entry")
    );
    assert_eq!(
        loaded.comments.get(&fn_info.va).map(String::as_str),
        Some("qa_inline_comment")
    );
    assert_eq!(loaded.bookmarks, vec![fn_info.va]);
    assert_eq!(loaded.patches.len(), 1);

    // Verify decompiler respects rename & comment
    let decomp = decompile_function(&analysis, fn_info.va, &loaded);
    assert_eq!(decomp.name, "qa_renamed_entry");
    let joined: String = decomp
        .lines
        .iter()
        .map(|l| l.plain.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains("qa_renamed_entry"),
        "decompiler should emit renamed function name"
    );

    // Verify patched binary export
    let patched_bin = std::env::temp_dir().join("void_reverse_qa_patched.exe");
    let count = export_patched_binary(&image, &loaded.patches, &patched_bin)
        .expect("export_patched_binary");
    assert_eq!(count, 1);

    let patched_raw = std::fs::read(&patched_bin).expect("read patched binary");
    let off = image.va_to_offset(fn_info.va).expect("va_to_offset");
    assert_eq!(&patched_raw[off..off + 2], &[0x90, 0x90]);

    let _ = std::fs::remove_file(&proj_path);
    let _ = std::fs::remove_file(&patched_bin);
}

#[test]
fn test_crash_hardening_negative_inputs() {
    let tmp = std::env::temp_dir();

    // 1. 0-byte file
    let empty_path = tmp.join("void_reverse_empty.bin");
    std::fs::write(&empty_path, &[]).expect("write empty");
    assert!(load_binary(&empty_path).is_err(), "0-byte file must return Err");
    let _ = std::fs::remove_file(&empty_path);

    // 2. Garbage bytes
    let garbage_path = tmp.join("void_reverse_garbage.bin");
    let garbage: Vec<u8> = (0..4096u32).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
    std::fs::write(&garbage_path, &garbage).expect("write garbage");
    assert!(load_binary(&garbage_path).is_err(), "garbage file must return Err");
    let _ = std::fs::remove_file(&garbage_path);

    // 3. Truncated ELF64 header
    if let Some(libanogs) = resolve_test_lib("libanogs.so") {
        let full = std::fs::read(&libanogs).expect("read libanogs");
        let trunc_elf = tmp.join("void_reverse_trunc_elf.so");
        std::fs::write(&trunc_elf, &full[..40.min(full.len())]).expect("write trunc elf");
        assert!(load_binary(&trunc_elf).is_err(), "truncated ELF must return Err");
        let _ = std::fs::remove_file(&trunc_elf);
    }

    // 4. Truncated PE64 header
    let fxc_buf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fxc_shim.exe");
    let fxc_path = fxc_buf.as_path();
    let fxc_raw = std::fs::read(fxc_path).expect("read fxc_shim");
    let trunc_pe = tmp.join("void_reverse_trunc_pe.exe");
    std::fs::write(&trunc_pe, &fxc_raw[..128.min(fxc_raw.len())]).expect("write trunc pe");
    assert!(load_binary(&trunc_pe).is_err(), "truncated PE must return Err");
    let _ = std::fs::remove_file(&trunc_pe);

    // 5. Invalid AOB patterns & out-of-bounds VAs on valid binary
    let image = Arc::new(load_binary(fxc_path).expect("load fxc_shim"));
    let analysis = analyze_binary(image.clone(), None).expect("analyze fxc_shim");

    for bad_aob in ["", "   ", "ZZ XX", "FD 777"] {
        assert!(
            scan_aob(&image, Some(&analysis), bad_aob).is_err(),
            "invalid AOB {:?} must return Err",
            bad_aob
        );
    }

    for bad_va in [0u64, 0xDEAD_BEEF_DEAD_BEEF, u64::MAX] {
        assert!(image.va_to_offset(bad_va).is_none());
        assert!(image.read_bytes(bad_va, 16).is_none());
        let d = decompile_function(&analysis, bad_va, &ProjectAnnotations::default());
        assert!(!d.name.is_empty());
    }

    // 6. Malformed .voidproj JSON
    let bad_proj = tmp.join("void_reverse_bad.voidproj");
    std::fs::write(&bad_proj, "{not valid json!!!").expect("write bad proj");
    assert!(load_project(&bad_proj).is_err(), "malformed JSON must return Err");
    let _ = std::fs::remove_file(&bad_proj);

    // 7. Out-of-bounds patch export
    let bad_patches = vec![BytePatch {
        va: 0xFFFF_FFFF_0000_1000,
        original: vec![0x00],
        patched: vec![0x90],
        note: None,
    }];
    let bad_out = tmp.join("void_reverse_bad_patch.exe");
    assert!(
        export_patched_binary(&image, &bad_patches, &bad_out).is_err(),
        "out-of-bounds patch must return Err"
    );
    let _ = std::fs::remove_file(&bad_out);
}

#[test]
fn test_pe32_x86_and_gcc_c_export_regression() {
    let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
    let tmp = std::env::temp_dir();

    // 1. PE32 x86: SysWOW64\notepad.exe (stripped MSVC prologues + CALL target seeding)
    let notepad32 = Path::new(r"C:\Windows\SysWOW64\notepad.exe");
    if notepad32.exists() {
        let img = Arc::new(load_binary(notepad32).expect("load SysWOW64 notepad.exe"));
        assert_eq!(img.format, BinaryFormat::Pe32);
        assert_eq!(img.arch, Architecture::X86);
        let analysis = analyze_binary(img, None).expect("analyze SysWOW64 notepad.exe");
        assert!(
            analysis.functions.len() >= 400,
            "expected >= 400 functions in PE32 notepad.exe, got {}",
            analysis.functions.len()
        );

        let out_c = tmp.join("void_reverse_qa_notepad32.c");
        let stats = export_all_to_c(&analysis, &ProjectAnnotations::default(), &out_c, |_, _| {})
            .expect("export notepad32.c");
        assert_eq!(stats.functions_exported, analysis.functions.len());

        if gcc.exists() {
            let status = std::process::Command::new(gcc)
                .args(["-fsyntax-only", "-w"])
                .arg(&out_c)
                .status()
                .expect("run gcc -fsyntax-only on notepad32.c");
            assert!(status.success(), "gcc -fsyntax-only failed on notepad32.c");
        }
        let _ = std::fs::remove_file(&out_c);
    }

    // 2. PE32 x86: SysWOW64\kernel32.dll (exports + MoveFileExA param recovery + GCC check)
    let k32_32 = Path::new(r"C:\Windows\SysWOW64\kernel32.dll");
    if k32_32.exists() {
        let img = Arc::new(load_binary(k32_32).expect("load SysWOW64 kernel32.dll"));
        assert_eq!(img.format, BinaryFormat::Pe32);
        assert_eq!(img.arch, Architecture::X86);
        assert!(
            img.exports.len() > 500,
            "expected > 500 exports in SysWOW64 kernel32.dll, got {}",
            img.exports.len()
        );
        let analysis = analyze_binary(img, None).expect("analyze SysWOW64 kernel32.dll");
        assert!(
            analysis.functions.len() >= 1000,
            "expected >= 1000 functions in SysWOW64 kernel32.dll, got {}",
            analysis.functions.len()
        );

        let out_c = tmp.join("void_reverse_qa_k32_32.c");
        export_all_to_c(&analysis, &ProjectAnnotations::default(), &out_c, |_, _| {})
            .expect("export k32_32.c");
        if gcc.exists() {
            let status = std::process::Command::new(gcc)
                .args(["-fsyntax-only", "-w"])
                .arg(&out_c)
                .status()
                .expect("run gcc -fsyntax-only on k32_32.c");
            assert!(status.success(), "gcc -fsyntax-only failed on k32_32.c");
        }
        let _ = std::fs::remove_file(&out_c);
    }

    // 3. ELF64 AArch64: libanogs.so full .c GCC syntax check
    if let (Some(anogs), true) = (resolve_test_lib("libanogs.so"), gcc.exists()) {
        let img = Arc::new(load_binary(&anogs).expect("load libanogs.so"));
        let analysis = analyze_binary(img, None).expect("analyze libanogs.so");
        let out_c = tmp.join("void_reverse_qa_anogs_gcc.c");
        export_all_to_c(&analysis, &ProjectAnnotations::default(), &out_c, |_, _| {})
            .expect("export anogs.c");
        let status = std::process::Command::new(gcc)
            .args(["-fsyntax-only", "-w"])
            .arg(&out_c)
            .status()
            .expect("run gcc -fsyntax-only on libanogs.so.c");
        assert!(status.success(), "gcc -fsyntax-only failed on libanogs.so.c");
        let _ = std::fs::remove_file(&out_c);
    }
}
