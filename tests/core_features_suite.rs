mod common;

use std::path::Path;
use std::sync::Arc;
use void_reverse::core::analyzer::{analyze_binary, reanalyze_after_patches, scan_aob};
use void_reverse::core::demangle::{demangle_symbol, short_demangled_name};
use void_reverse::core::disasm::disassemble_range;
use void_reverse::core::loader::{load_binary, load_binary_from_bytes, load_raw_bytes};
use void_reverse::core::project::{
    export_disasm_asm, export_ghidra_python, export_ida_idc, export_patched_binary,
    export_symbols_json, load_project, save_project,
};
use void_reverse::core::search::{
    search_aob_matches, search_immediate, search_instructions, search_text,
};
use void_reverse::core::signatures::generate_signature;
use void_reverse::core::types::{
    Architecture, BinaryFormat, BytePatch, CallingConvention, InsnKind, ProjectAnnotations,
    StringEncoding, XrefKind,
};
use void_reverse::core::types_db::{parse_function_prototype, TypeDb};

#[test]
fn test_demangler_itanium_rust_msvc() {
    // Itanium C++
    let cpp = demangle_symbol("_ZN4void7reverse7Decoder6decodeEPKhm")
        .expect("demangle Itanium C++");
    assert!(cpp.contains("void::reverse::Decoder::decode"), "got {cpp}");

    // Rust legacy
    let rust_leg = demangle_symbol("_ZN12void_reverse4core4test17h0123456789abcdefE")
        .expect("demangle Rust legacy");
    assert!(
        rust_leg.contains("void_reverse::core::test"),
        "got {rust_leg}"
    );
    assert!(
        !rust_leg.contains("17h0123456789abcdef"),
        "hash should be stripped: {rust_leg}"
    );

    // MSVC C++
    let msvc = demangle_symbol("?decode@Decoder@reverse@@QEAAHPEBD@Z")
        .expect("demangle MSVC");
    assert!(
        msvc.contains("reverse::Decoder::decode"),
        "got {msvc}"
    );

    // Versioned ELF symbol
    let short = short_demangled_name("_ZN4void7reverse9target_fnEi@@VER_1.0");
    assert!(short.contains("void::reverse::target_fn"), "got {short}");
    assert!(!short.contains('('), "short name should omit params: {short}");

    // Non-mangled stays None
    assert!(demangle_symbol("plain_c_symbol").is_none());
}

#[test]
fn test_synthetic_elf64_aarch64_loader_disasm_xrefs_navband() {
    let bytes = common::build_synthetic_elf64_aarch64();
    let img = Arc::new(load_binary_from_bytes("synth_a64.so", bytes).expect("load synth_a64"));
    assert_eq!(img.format, BinaryFormat::Elf64);
    assert_eq!(img.arch, Architecture::AArch64);
    assert!(img.is_64bit);

    let analysis = analyze_binary(img.clone(), None).expect("analyze synth_a64");
    assert!(
        analysis.functions.len() >= 2,
        "expected >= 2 functions, got {}",
        analysis.functions.len()
    );

    let target_fn = analysis
        .function_at(0x1000)
        .expect("target_fn at 0x1000");
    assert_eq!(target_fn.calling_convention, CallingConvention::Aapcs64);
    assert_eq!(
        target_fn.calling_convention.c_keyword(),
        "",
        "AArch64 must NEVER emit __fastcall"
    );
    assert!(
        target_fn
            .demangled_name
            .as_deref()
            .is_some_and(|d| d.contains("void::reverse::target_fn")),
        "expected demangled Itanium name, got {:?}",
        target_fn.demangled_name
    );

    // Verify helper_fn has incoming Call XREF from target_fn
    let call_xrefs = analysis
        .xrefs_to
        .get(&0x1040)
        .expect("xrefs_to helper_fn (0x1040)");
    assert!(
        call_xrefs.iter().any(|x| x.kind == XrefKind::Call),
        "expected Call xref to 0x1040, got {:?}",
        call_xrefs
    );
    assert!(
        analysis.callers_of(0x1040).contains(&0x1000),
        "callers_of(0x1040) must contain 0x1000"
    );
    assert!(
        analysis.callees_of(0x1000).contains(&0x1040),
        "callees_of(0x1000) must contain 0x1040"
    );

    // Verify ASCII + UTF-16LE strings detected in .rodata
    assert!(
        analysis
            .strings
            .iter()
            .any(|s| s.value == "void_reverse_hello" && matches!(s.encoding, StringEncoding::Ascii | StringEncoding::Utf8)),
        "expected ASCII string void_reverse_hello in {:?}",
        analysis.strings
    );
    assert!(
        analysis
            .strings
            .iter()
            .any(|s| s.value == "WideTest" && s.encoding == StringEncoding::Utf16Le),
        "expected UTF-16LE string WideTest in {:?}",
        analysis.strings
    );

    // Verify ADRP+ADD resolved string XREF to 0x2000
    let str_xrefs = analysis.xrefs_to.get(&0x2000);
    assert!(
        str_xrefs.is_some_and(|xs| xs
            .iter()
            .any(|x| matches!(x.kind, XrefKind::StringRef | XrefKind::AddressLoad))),
        "expected ADRP+ADD string/address xref to 0x2000, got {:?}",
        str_xrefs
    );

    // Verify stack frame & CFG metadata & NavBand
    assert!(
        target_fn.stack_frame.frame_size >= 0x20,
        "expected frame_size >= 0x20, got {:?}",
        target_fn.stack_frame
    );
    assert!(
        analysis.cfg_meta.contains_key(&0x1000),
        "expected CfgMetadata dominators for 0x1000"
    );
    assert!(!analysis.nav_band.is_empty(), "nav_band must not be empty");

    // Verify SigMaker produces unique signature for target_fn
    let sig = generate_signature(&img, &analysis, 0x1000, 32).expect("generate_signature");
    assert!(sig.is_unique, "expected unique sig, got {:?}", sig);
    assert_eq!(sig.match_count, 1);

    // Verify all 4 search engines work
    let imm = search_immediate(&analysis, 0xA319, 16);
    assert!(!imm.is_empty(), "search_immediate(0xA319) must hit");
    let txt = search_text(&img, Some(&analysis), "void_reverse_hello", false, 16);
    assert!(!txt.is_empty(), "search_text must hit");
    let insn = search_instructions(&analysis, "movk", 16);
    assert!(!insn.is_empty(), "search_instructions('movk') must hit");
    let aob = search_aob_matches(&img, Some(&analysis), "FD 7B BE A9", 16).expect("search_aob");
    assert_eq!(aob.len(), 1);
}

#[test]
fn test_synthetic_elf64_x86_64_sysv_rip_xrefs_and_classification() {
    let bytes = common::build_synthetic_elf64_x86_64();
    let img = Arc::new(load_binary_from_bytes("synth_x64.so", bytes).expect("load synth_x64"));
    assert_eq!(img.format, BinaryFormat::Elf64);
    assert_eq!(img.arch, Architecture::X86_64);

    let analysis = analyze_binary(img.clone(), None).expect("analyze synth_x64");
    let f = analysis.function_at(0x1000).expect("compute_x64 at 0x1000");
    assert_eq!(f.calling_convention, CallingConvention::SysVAmd64);
    assert_eq!(f.calling_convention.c_keyword(), "");

    let insns = analysis.disasm_by_func.get(&0x1000).expect("disasm 0x1000");
    assert!(
        insns.iter().any(|i| i.kind == InsnKind::DataTransfer),
        "x86_64 must emit InsnKind::DataTransfer"
    );
    assert!(
        insns.iter().any(|i| i.kind == InsnKind::Arithmetic),
        "x86_64 must emit InsnKind::Arithmetic"
    );
    assert!(
        insns.iter().any(|i| i.kind == InsnKind::Call && i.branch_target == Some(0x1040)),
        "expected call to 0x1040"
    );
    assert!(
        insns.iter().any(|i| i.kind == InsnKind::Return),
        "expected Return instruction"
    );

    // RIP-relative LEA to 0x2000 string "hello_x64_sysv"
    assert!(
        analysis.strings.iter().any(|s| s.value == "hello_x64_sysv"),
        "expected string hello_x64_sysv"
    );
    let str_xr = analysis.xrefs_to.get(&0x2000);
    assert!(
        str_xr.is_some_and(|xs| !xs.is_empty()),
        "expected RIP-relative xref to 0x2000"
    );
    assert!(analysis.callers_of(0x1040).contains(&0x1000));
}

#[test]
fn test_synthetic_elf32_arm32_and_macho64_arm64() {
    // 1. ELF32 ARM32
    let arm_bytes = common::build_synthetic_elf32_arm32();
    let arm_img = Arc::new(load_binary_from_bytes("synth_arm32.so", arm_bytes).expect("load arm32"));
    assert_eq!(arm_img.format, BinaryFormat::Elf32);
    assert_eq!(arm_img.arch, Architecture::Arm32);
    let arm_analysis = analyze_binary(arm_img.clone(), None).expect("analyze arm32");
    let arm_fn = arm_analysis.function_at(0x1000).expect("arm32_add at 0x1000");
    assert_eq!(arm_fn.calling_convention, CallingConvention::Aapcs32);
    let arm_insns = arm_analysis.disasm_by_func.get(&0x1000).expect("arm32 insns");
    assert!(arm_insns.len() >= 4, "expected >= 4 ARM32 insns, got {}", arm_insns.len());
    assert!(
        arm_insns.iter().any(|i| i.kind == InsnKind::Return),
        "pop {{r4, pc}} must classify as InsnKind::Return"
    );
    // Ensure `bic` / `bkpt` are NOT misclassified as CondBranch
    let bic_bytes = [0x01, 0x00, 0xC0, 0xE3]; // bic r0, r0, #1
    let bic_insns = disassemble_range(&Architecture::Arm32, &bic_bytes, 0x2000, None);
    assert_eq!(bic_insns.len(), 1);
    assert_ne!(
        bic_insns[0].kind,
        InsnKind::CondBranch,
        "ARM32 bic must NOT be misclassified as CondBranch"
    );

    // 2. Mach-O 64 ARM64 (verify executable section fix + LC_FUNCTION_STARTS!)
    let macho_bytes = common::build_synthetic_macho64_arm64();
    let macho_img =
        Arc::new(load_binary_from_bytes("synth_macho64", macho_bytes).expect("load macho64"));
    assert_eq!(macho_img.format, BinaryFormat::MachO64);
    assert_eq!(macho_img.arch, Architecture::AArch64);
    assert!(
        macho_img.sections.iter().any(|s| s.executable),
        "Mach-O __text section MUST be marked executable"
    );
    assert!(
        !macho_img.macho_function_starts.is_empty(),
        "LC_FUNCTION_STARTS must be parsed"
    );
    let macho_analysis = analyze_binary(macho_img.clone(), None).expect("analyze macho64");
    assert!(
        macho_analysis.function_at(0x1_0000_1000).is_some(),
        "Mach-O function at 0x100001000 must be discovered"
    );
    assert!(
        macho_analysis
            .strings
            .iter()
            .any(|s| s.value == "macho_arm64_banner"),
        "Mach-O __cstring must be scanned"
    );
}

#[test]
fn test_raw_binary_and_live_patch_reanalysis() {
    let code = vec![
        0x55, 0x48, 0x89, 0xE5, // push rbp; mov rbp, rsp
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (offset 4, len 5)
        0x5D, 0xC3, // pop rbp; ret
    ];
    let img = Arc::new(load_raw_bytes("raw_x64.bin", code, Architecture::X86_64, 0x4000));
    assert_eq!(img.format, BinaryFormat::Raw);
    let mut analysis = analyze_binary(img, None).expect("analyze raw");
    let insns_before = analysis.disasm_by_func.get(&0x4000).expect("disasm 0x4000");
    assert!(insns_before.iter().any(|i| i.mnemonic == "mov"));

    // Patch `mov eax, 1` (5 bytes at 0x4004) to 5 NOPs and live-reanalyze
    let patches = vec![BytePatch {
        va: 0x4004,
        original: vec![0xB8, 0x01, 0x00, 0x00, 0x00],
        patched: vec![0x90, 0x90, 0x90, 0x90, 0x90],
        note: Some("nop out return const".into()),
    }];
    let touched = reanalyze_after_patches(&mut analysis, &patches).expect("reanalyze_after_patches");
    assert!(touched.contains(&0x4000), "touched should contain 0x4000");
    let insns_after = analysis.disasm_by_func.get(&0x4000).expect("disasm after");
    assert!(
        insns_after.iter().filter(|i| i.kind == InsnKind::Nop).count() >= 5,
        "live re-disassembly must show 5 NOPs after patch, got {:?}",
        insns_after.iter().map(|i| &i.mnemonic).collect::<Vec<_>>()
    );
}

#[test]
fn test_type_db_struct_parsing_offsets_and_prototypes() {
    let mut db = TypeDb::with_standard_types(true);
    assert_eq!(db.size_of("int64_t"), Some(8));
    assert_eq!(db.size_of("uint32_t"), Some(4));
    assert_eq!(db.size_of("void*"), Some(8));

    let added = db
        .parse_and_add_c_decl(
            "struct Packet { uint8_t tag; uint32_t length; uint64_t payload_ptr; int16_t flags; };",
        )
        .expect("parse struct Packet");
    assert!(added.iter().any(|n| n == "Packet"), "added={added:?}");
    // Natural alignment on 64-bit: tag@0 (1B), pad 3B, length@4 (4B), payload_ptr@8 (8B), flags@16 (2B), tail pad 6B => 24B
    assert_eq!(db.size_of("Packet"), Some(24));
    assert_eq!(db.align_of("Packet"), Some(8));
    assert_eq!(
        db.field_at_offset("Packet", 4).map(|f| f.name.as_str()),
        Some("length")
    );
    assert_eq!(
        db.field_at_offset("Packet", 8).map(|f| f.name.as_str()),
        Some("payload_ptr")
    );
    assert_eq!(
        db.resolve_field_path("Packet", 16).map(|(p, _)| p),
        Some("flags".to_string())
    );

    let c_decl = db.format_c_decl("Packet").expect("format_c_decl");
    assert!(c_decl.contains("struct Packet"));
    assert!(c_decl.contains("payload_ptr"));

    let header = db.export_c_header();
    assert!(header.contains("struct Packet"));

    let proto = parse_function_prototype("int64_t decode_pkt(const Packet* pkt, size_t len)")
        .expect("parse_function_prototype");
    assert_eq!(proto.name, "decode_pkt");
    assert_eq!(proto.params.len(), 2);
    assert_eq!(proto.params[0].name, "pkt");
    assert_eq!(proto.params[1].name, "len");
}

#[test]
fn test_project_vrev_roundtrip_undo_redo_and_exporters() {
    let fxc_buf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fxc_shim.exe");
    let fxc_path = fxc_buf.as_path();
    let img = Arc::new(load_binary(fxc_path).expect("load fxc_shim.exe"));
    let analysis = analyze_binary(img.clone(), None).expect("analyze fxc_shim.exe");

    // Verify COFF local labels (`.l_startw` etc.) did NOT truncate WinMainCRTStartup to 4 bytes!
    if let Some(startup) = analysis.functions.iter().find(|f| f.name == "WinMainCRTStartup") {
        assert!(
            startup.size > 4,
            "WinMainCRTStartup must NOT be truncated to 4 bytes by .l_startw local label (got size={})",
            startup.size
        );
    }
    // Verify no function has CC=2 with 1 block and 0 edges
    for f in &analysis.functions {
        if f.block_count == 1 {
            if let Some(cfg) = analysis.cfgs.get(&f.va) {
                if cfg.blocks.iter().all(|b| b.succs.is_empty()) {
                    assert_eq!(
                        f.cyclomatic_complexity, 1,
                        "1-block 0-edge function {} must have CC=1, got {}",
                        f.name, f.cyclomatic_complexity
                    );
                }
            }
        }
    }

    let fn0 = analysis
        .functions
        .iter()
        .find(|f| !f.is_import_stub && f.size >= 8 && img.va_to_offset(f.va).is_some())
        .expect("patchable func");

    let mut proj = ProjectAnnotations {
        binary_path: fxc_path.to_string_lossy().to_string(),
        ..ProjectAnnotations::default()
    };
    proj.renames.insert(fn0.va, "custom_main_entry".into());
    proj.comments.insert(fn0.va, "entry comment".into());
    proj.anterior_comments.insert(fn0.va, "anterior banner".into());
    proj.set_func_prototype(fn0.va, "int custom_main_entry(int argc, char** argv)");
    proj.set_var_rename(fn0.va, "v1", "ctx_ptr");
    proj.set_var_type(fn0.va, "ctx_ptr", "void*");
    proj.types_db
        .parse_and_add_c_decl("struct SavedNode { int id; void* next; };")
        .expect("add struct");

    let orig = img.read_bytes(fn0.va, 2).unwrap().to_vec();
    proj.push_patch(BytePatch {
        va: fn0.va,
        original: orig.clone(),
        patched: vec![0x90, 0x90],
        note: Some("nop2".into()),
    });
    assert_eq!(proj.patches.len(), 1);
    assert!(proj.undo_last_patch().is_some());
    assert_eq!(proj.patches.len(), 0);
    assert!(proj.redo_last_patch().is_some());
    assert_eq!(proj.patches.len(), 1);

    let tmp = std::env::temp_dir();
    let vrev_path = tmp.join("void_reverse_qa_roundtrip.vrev");
    let asm_path = tmp.join("void_reverse_qa_export.asm");
    let sym_path = tmp.join("void_reverse_qa_syms.json");
    let idc_path = tmp.join("void_reverse_qa_syms.idc");
    let ghidra_path = tmp.join("void_reverse_qa_syms.py");
    let patched_path = tmp.join("void_reverse_qa_patched2.exe");

    save_project(&vrev_path, &proj).expect("save .vrev");
    let loaded = load_project(&vrev_path).expect("load .vrev");
    assert_eq!(
        loaded.renames.get(&fn0.va).map(String::as_str),
        Some("custom_main_entry")
    );
    assert_eq!(
        loaded.anterior_comments.get(&fn0.va).map(String::as_str),
        Some("anterior banner")
    );
    assert!(loaded.types_db.get("SavedNode").is_some());
    assert_eq!(loaded.patches.len(), 1);

    let asm_n = export_disasm_asm(&analysis, &loaded, Some(fn0.va), &asm_path).expect("export asm");
    assert!(asm_n > 0);
    let asm_txt = std::fs::read_to_string(&asm_path).unwrap();
    assert!(asm_txt.contains("custom_main_entry"));
    assert!(asm_txt.contains("anterior banner"));

    let sym_n = export_symbols_json(&analysis, &loaded, &sym_path).expect("export json");
    assert_eq!(sym_n, analysis.functions.len());
    let idc_n = export_ida_idc(&analysis, &loaded, &idc_path).expect("export idc");
    assert!(idc_n > 0);
    let gh_n = export_ghidra_python(&analysis, &loaded, &ghidra_path).expect("export ghidra py");
    assert!(gh_n > 0);
    let p_n = export_patched_binary(&img, &loaded.patches, &patched_path).expect("export patched");
    assert_eq!(p_n, 1);

    for p in [&vrev_path, &asm_path, &sym_path, &idc_path, &ghidra_path, &patched_path] {
        let _ = std::fs::remove_file(p);
    }
}

#[test]
fn test_gcc_compiled_pe64_ground_truth_analysis() {
    let Some(exe_path) = common::compile_synthetic_pe64_with_gcc("core_gt") else {
        return;
    };
    let img = Arc::new(load_binary(&exe_path).expect("load gcc fixture"));
    assert_eq!(img.format, BinaryFormat::Pe64);
    assert_eq!(img.arch, Architecture::X86_64);
    let analysis = analyze_binary(img.clone(), None).expect("analyze gcc fixture");

    for expected_fn in ["helper_scale", "branch_fn", "loop_sum", "switch_dispatch", "struct_reader"] {
        assert!(
            analysis.functions.iter().any(|f| f.name == expected_fn),
            "expected function {expected_fn} in GCC PE64 fixture"
        );
    }
    assert!(
        analysis
            .strings
            .iter()
            .any(|s| s.value.contains("void_fixture_packet")),
        "expected string void_fixture_packet"
    );

    // AOB scan must succeed cleanly
    let aob = scan_aob(&img, Some(&analysis), "55 48 89 E5").expect("scan_aob");
    assert!(!aob.is_empty(), "expected push rbp; mov rbp, rsp hits");

    let _ = std::fs::remove_file(&exe_path);
}
