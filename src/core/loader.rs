use crate::core::demangle::demangle_symbol;
use crate::core::types::{
    Architecture, BinaryFormat, BinaryImage, DynamicTagInfo, PltStub, RelocationInfo, RelroLevel,
    ResourceInfo, RichHeaderEntry, SectionInfo, SecurityFlags, SegmentInfo, SymbolInfo, SymbolKind,
};
use anyhow::{Context, Result};
use object::elf;
use object::macho;
use object::pe;
use object::read::elf::{ElfFile32, ElfFile64, ProgramHeader};
use object::read::macho::{
    FatArch, LoadCommandVariant, MachHeader, MachOFatFile32, MachOFatFile64, MachOFile32,
    MachOFile64,
};
use object::read::pe::{PeFile32, PeFile64};
use object::{
    Architecture as ObjArch, Endianness, File as ObjFile, Object, ObjectSection, ObjectSegment,
    ObjectSymbol, SectionFlags, SegmentFlags, SymbolKind as ObjSymKind,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;
use std::sync::Arc;

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn windowed_entropy(data: &[u8], max_windows: usize) -> Vec<f32> {
    if data.is_empty() || max_windows == 0 {
        return Vec::new();
    }
    let chunk_size = (data.len() / max_windows).max(256);
    data.chunks(chunk_size)
        .take(max_windows)
        .map(|c| shannon_entropy(c) as f32)
        .collect()
}

fn map_arch(arch: ObjArch) -> Architecture {
    match arch {
        ObjArch::Aarch64 => Architecture::AArch64,
        ObjArch::Arm => Architecture::Arm32,
        ObjArch::X86_64 => Architecture::X86_64,
        ObjArch::I386 => Architecture::X86,
        other => Architecture::Unknown(format!("{:?}", other)),
    }
}

fn map_format(obj: &ObjFile<'_>) -> BinaryFormat {
    match (obj.format(), obj.is_64()) {
        (object::BinaryFormat::Elf, true) => BinaryFormat::Elf64,
        (object::BinaryFormat::Elf, false) => BinaryFormat::Elf32,
        (object::BinaryFormat::Pe, true) => BinaryFormat::Pe64,
        (object::BinaryFormat::Pe, false) => BinaryFormat::Pe32,
        (object::BinaryFormat::MachO, true) => BinaryFormat::MachO64,
        (object::BinaryFormat::MachO, false) => BinaryFormat::MachO32,
        _ => BinaryFormat::Unknown,
    }
}

pub fn load_binary(path: &Path) -> Result<BinaryImage> {
    let raw_bytes = std::fs::read(path)
        .with_context(|| format!("failed to read binary {}", path.display()))?;
    if raw_bytes.is_empty() {
        anyhow::bail!("binary {} is empty (0 bytes)", path.display());
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());
    load_binary_from_bytes_inner(&path.display().to_string(), &file_name, raw_bytes)
}

pub fn load_binary_from_bytes(name: &str, data: Vec<u8>) -> Result<BinaryImage> {
    if data.is_empty() {
        anyhow::bail!("binary {name} is empty (0 bytes)");
    }
    load_binary_from_bytes_inner(name, name, data)
}

pub fn load_raw_binary(path: &Path, arch: Architecture, base_va: u64) -> Result<BinaryImage> {
    let raw_bytes = std::fs::read(path)
        .with_context(|| format!("failed to read raw binary {}", path.display()))?;
    if raw_bytes.is_empty() {
        anyhow::bail!("raw binary {} is empty (0 bytes)", path.display());
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());
    let mut img = load_raw_bytes(&file_name, raw_bytes, arch, base_va);
    img.path = path.display().to_string();
    Ok(img)
}

pub fn load_raw_bytes(
    file_name: &str,
    raw_bytes: Vec<u8>,
    arch: Architecture,
    base_va: u64,
) -> BinaryImage {
    let file_size = raw_bytes.len() as u64;
    let entropy = shannon_entropy(&raw_bytes);
    let entropy_windows = windowed_entropy(&raw_bytes, 128);
    let is_64bit = arch.is_64bit();
    let section = SectionInfo {
        name: ".text".to_string(),
        va: base_va,
        size: file_size,
        file_offset: 0,
        file_size,
        flags: 0,
        readable: true,
        writable: true,
        executable: true,
        entropy,
        entropy_windows,
    };
    let segment = SegmentInfo {
        name: "RAW".to_string(),
        va: base_va,
        mem_size: file_size,
        file_offset: 0,
        file_size,
        readable: true,
        writable: true,
        executable: true,
    };
    BinaryImage {
        path: file_name.to_string(),
        file_name: file_name.to_string(),
        file_size,
        format: BinaryFormat::Raw,
        arch,
        is_64bit,
        little_endian: true,
        entry_point: base_va,
        image_base: base_va,
        data: Arc::new(raw_bytes),
        sections: vec![section],
        segments: vec![segment],
        overall_entropy: entropy,
        security: SecurityFlags {
            stripped: true,
            ..SecurityFlags::default()
        },
        ..BinaryImage::default()
    }
}

/// If `data` is a Mach-O Fat/Universal archive, extracts the best single-arch slice.
fn unwrap_macho_fat_if_needed(data: Vec<u8>) -> Vec<u8> {
    if data.len() < 8 {
        return data;
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    if magic == macho::FAT_MAGIC || magic == macho::FAT_CIGAM {
        if let Ok(fat) = MachOFatFile32::parse(&data[..]) {
            let best = fat
                .arches()
                .iter()
                .max_by_key(|a| match a.architecture() {
                    ObjArch::Aarch64 => 4,
                    ObjArch::X86_64 => 3,
                    ObjArch::Arm => 2,
                    ObjArch::I386 => 1,
                    _ => 0,
                });
            if let Some(arch) = best {
                if let Ok(slice) = arch.data(&data[..]) {
                    return slice.to_vec();
                }
            }
        }
    } else if magic == macho::FAT_MAGIC_64 || magic == macho::FAT_CIGAM_64 {
        if let Ok(fat) = MachOFatFile64::parse(&data[..]) {
            let best = fat
                .arches()
                .iter()
                .max_by_key(|a| match a.architecture() {
                    ObjArch::Aarch64 => 4,
                    ObjArch::X86_64 => 3,
                    ObjArch::Arm => 2,
                    ObjArch::I386 => 1,
                    _ => 0,
                });
            if let Some(arch) = best {
                if let Ok(slice) = arch.data(&data[..]) {
                    return slice.to_vec();
                }
            }
        }
    }
    data
}

fn looks_like_text_or_source(file_name: &str, data: &[u8]) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    for ext in [
        ".so.c", ".c", ".h", ".cpp", ".hpp", ".cc", ".cxx", ".rs", ".py", ".idc", ".asm", ".txt",
        ".md", ".json", ".xml", ".yaml", ".yml", ".toml", ".vrev", ".voidproj",
    ] {
        if lower.ends_with(ext) {
            return Some(ext);
        }
    }
    let sample = &data[..data.len().min(512)];
    if sample.len() >= 16 {
        let printable = sample
            .iter()
            .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7E).contains(&b))
            .count();
        if printable * 100 / sample.len() >= 95 {
            return Some("plain text/source");
        }
    }
    None
}

fn load_binary_from_bytes_inner(
    full_path: &str,
    file_name: &str,
    raw_bytes: Vec<u8>,
) -> Result<BinaryImage> {
    let raw_bytes = unwrap_macho_fat_if_needed(raw_bytes);
    let data = Arc::new(raw_bytes);
    let file_size = data.len() as u64;

    let obj = match ObjFile::parse(&data[..]) {
        Ok(o) => o,
        Err(err) => {
            if let Some(kind) = looks_like_text_or_source(file_name, &data) {
                anyhow::bail!(
                    "'{file_name}' appears to be a {kind} text file ({file_size} bytes), not a compiled PE/ELF/Mach-O executable binary. Open compiled binaries (.exe, .dll, .so, .dylib, .elf) or use Types / Project import for headers and projects."
                );
            }
            return Err(err)
                .with_context(|| format!("failed to parse binary headers for {full_path}"));
        }
    };

    let format = map_format(&obj);
    let arch = map_arch(obj.architecture());
    let is_64bit = obj.is_64();
    let little_endian = obj.endianness() == Endianness::Little;
    let entry_point = obj.entry();
    let image_base = obj.relative_address_base();

    let mut segments = Vec::new();
    for seg in obj.segments() {
        let name = seg
            .name()
            .ok()
            .flatten()
            .unwrap_or("LOAD")
            .to_string();
        let (file_offset, file_size) = seg.file_range();
        let (readable, writable, executable) = match seg.flags() {
            SegmentFlags::Elf { p_flags } => (
                (p_flags & elf::PF_R) != 0,
                (p_flags & elf::PF_W) != 0,
                (p_flags & elf::PF_X) != 0,
            ),
            SegmentFlags::Coff { characteristics } => (
                (characteristics & pe::IMAGE_SCN_MEM_READ) != 0,
                (characteristics & pe::IMAGE_SCN_MEM_WRITE) != 0,
                (characteristics & pe::IMAGE_SCN_MEM_EXECUTE) != 0,
            ),
            SegmentFlags::MachO { initprot, .. } => (
                (initprot & 1) != 0,
                (initprot & 2) != 0,
                (initprot & 4) != 0,
            ),
            _ => (true, false, false),
        };
        segments.push(SegmentInfo {
            name,
            va: seg.address(),
            mem_size: seg.size(),
            file_offset,
            file_size,
            readable,
            writable,
            executable,
        });
    }

    let raw_sections: Vec<_> = obj.sections().collect();
    let segments_ref = &segments;
    let sections: Vec<SectionInfo> = raw_sections
        .par_iter()
        .map(|sec| {
            let name = sec.name().unwrap_or("<unnamed>").to_string();
            let va = sec.address();
            let size = sec.size();
            let (file_offset, file_size) = sec.file_range().unwrap_or((0, 0));
            let (readable, writable, executable, raw_flags) = match sec.flags() {
                SectionFlags::Elf { sh_flags } => (
                    (sh_flags & u64::from(elf::SHF_ALLOC)) != 0,
                    (sh_flags & u64::from(elf::SHF_WRITE)) != 0,
                    (sh_flags & u64::from(elf::SHF_EXECINSTR)) != 0,
                    sh_flags,
                ),
                SectionFlags::Coff { characteristics } => (
                    (characteristics & pe::IMAGE_SCN_MEM_READ) != 0,
                    (characteristics & pe::IMAGE_SCN_MEM_WRITE) != 0,
                    (characteristics & pe::IMAGE_SCN_MEM_EXECUTE) != 0,
                    u64::from(characteristics),
                ),
                SectionFlags::MachO { flags } => {
                    let containing = segments_ref
                        .iter()
                        .find(|sg| sg.mem_size > 0 && va >= sg.va && va < sg.va.saturating_add(sg.mem_size));
                    let sec_type = flags & macho::SECTION_TYPE;
                    let is_literal_or_data = matches!(
                        sec_type,
                        macho::S_CSTRING_LITERALS
                            | macho::S_4BYTE_LITERALS
                            | macho::S_8BYTE_LITERALS
                            | macho::S_16BYTE_LITERALS
                            | macho::S_LITERAL_POINTERS
                    ) || matches!(
                        name.as_str(),
                        "__cstring"
                            | "__const"
                            | "__objc_methname"
                            | "__objc_classname"
                            | "__objc_methtype"
                            | "__unwind_info"
                            | "__eh_frame"
                            | "__gcc_except_tab"
                    );
                    let attr_exec = (flags
                        & (macho::S_ATTR_PURE_INSTRUCTIONS | macho::S_ATTR_SOME_INSTRUCTIONS))
                        != 0;
                    let is_code_sec = !is_literal_or_data
                        && (attr_exec
                            || matches!(
                                name.as_str(),
                                "__text" | "__stubs" | "__stub_helper" | "__picsymbolstub4"
                            ));
                    let (r, w) = if let Some(sg) = containing {
                        (sg.readable, sg.writable)
                    } else {
                        (true, false)
                    };
                    (r, w, is_code_sec, u64::from(flags))
                }
                _ => (true, false, false, 0),
            };
            let slice = sec.data().unwrap_or(&[]);
            let entropy = shannon_entropy(slice);
            let entropy_windows = windowed_entropy(slice, 128);
            SectionInfo {
                name,
                va,
                size,
                file_offset,
                file_size,
                flags: raw_flags,
                readable,
                writable,
                executable,
                entropy,
                entropy_windows,
            }
        })
        .collect();

    let mut symbols = Vec::new();
    let mut exports = Vec::new();
    let mut imports = Vec::new();

    for sym in obj.symbols().chain(obj.dynamic_symbols()) {
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() {
            continue;
        }
        let kind = if sym.is_undefined() {
            SymbolKind::Import
        } else if sym.is_global() && sym.address() != 0 && sym.kind() == ObjSymKind::Text {
            SymbolKind::Export
        } else {
            match sym.kind() {
                ObjSymKind::Data => SymbolKind::Object,
                ObjSymKind::Tls => SymbolKind::Tls,
                ObjSymKind::Section => SymbolKind::Section,
                _ => SymbolKind::Local,
            }
        };
        let demangled = demangle_symbol(name);
        let info = SymbolInfo {
            name: name.to_string(),
            demangled,
            va: sym.address(),
            size: sym.size(),
            kind,
            library: None,
            section_index: sym.section_index().map(|i| i.0),
            forwarder: None,
            ordinal: None,
            is_delayed_import: false,
        };
        if kind == SymbolKind::Export {
            exports.push(info.clone());
        } else if kind == SymbolKind::Import {
            imports.push(info.clone());
        }
        symbols.push(info);
    }

    if let Ok(obj_exports) = obj.exports() {
        for exp in obj_exports {
            let name = String::from_utf8_lossy(exp.name()).to_string();
            if !name.is_empty() && !exports.iter().any(|e| e.va == exp.address() && e.name == name)
            {
                let demangled = demangle_symbol(&name);
                exports.push(SymbolInfo {
                    name,
                    demangled,
                    va: exp.address(),
                    size: 0,
                    kind: SymbolKind::Export,
                    library: None,
                    section_index: None,
                    forwarder: None,
                    ordinal: None,
                    is_delayed_import: false,
                });
            }
        }
    }

    let mut seen_imports: FxHashSet<(String, Option<String>)> = imports
        .iter()
        .map(|i| (i.name.clone(), i.library.clone()))
        .collect();
    if let Ok(obj_imports) = obj.imports() {
        for imp in obj_imports {
            let name = String::from_utf8_lossy(imp.name()).to_string();
            let lib = String::from_utf8_lossy(imp.library()).to_string();
            let lib_opt = if lib.is_empty() { None } else { Some(lib) };
            if !name.is_empty() && seen_imports.insert((name.clone(), lib_opt.clone())) {
                let demangled = demangle_symbol(&name);
                imports.push(SymbolInfo {
                    name,
                    demangled,
                    va: 0,
                    size: 0,
                    kind: SymbolKind::Import,
                    library: lib_opt,
                    section_index: None,
                    forwarder: None,
                    ordinal: None,
                    is_delayed_import: false,
                });
            }
        }
    }

    // Format-specific deep extraction
    let plt_stubs = extract_plt_stubs(&data, format, &arch, &sections);
    // Attach PLT GOT / stub VAs to matching ELF imports
    if !plt_stubs.is_empty() {
        let mut stub_by_name: FxHashMap<&str, &PltStub> = FxHashMap::default();
        for st in &plt_stubs {
            stub_by_name.insert(st.name.as_str(), st);
        }
        for imp in &mut imports {
            if imp.va == 0 {
                if let Some(st) = stub_by_name.get(imp.name.as_str()) {
                    imp.va = st.stub_va;
                }
            }
        }
    }

    let mut init_array = extract_pointer_array(&obj, ".init_array", is_64bit);
    let mut fini_array = extract_pointer_array(&obj, ".fini_array", is_64bit);

    let mut tls_callbacks = Vec::new();
    let mut rich_header = Vec::new();
    let mut relocations = Vec::new();
    let mut resources = Vec::new();
    let mut dynamic_tags = Vec::new();
    let mut macho_function_starts = Vec::new();
    let mut delayed_imports = Vec::new();
    let mut version_info = FxHashMap::default();

    match format {
        BinaryFormat::Pe64 | BinaryFormat::Pe32 => {
            enrich_pe_metadata(
                &data,
                format == BinaryFormat::Pe64,
                image_base,
                &sections,
                &mut imports,
                &mut exports,
                &mut delayed_imports,
                &mut tls_callbacks,
                &mut rich_header,
                &mut relocations,
                &mut resources,
                &mut version_info,
            );
            // Add delayed imports to imports list if not already present (O(1) per entry)
            for di in &delayed_imports {
                if seen_imports.insert((di.name.clone(), di.library.clone())) {
                    imports.push(di.clone());
                }
            }
        }
        BinaryFormat::Elf64 | BinaryFormat::Elf32 => {
            extract_elf_dynamic_and_relocs(
                &data,
                format == BinaryFormat::Elf64,
                &mut dynamic_tags,
                &mut relocations,
                &mut init_array,
                &mut fini_array,
            );
        }
        BinaryFormat::MachO64 | BinaryFormat::MachO32 => {
            macho_function_starts = extract_macho_function_starts(&data, format == BinaryFormat::MachO64, &segments);
        }
        _ => {}
    }

    exports.sort_by_key(|s| s.va);
    exports.dedup_by(|a, b| a.va == b.va && a.name == b.name);

    let security = detect_security(&obj, &data, format, &imports, &symbols);
    let build_id = obj
        .build_id()
        .ok()
        .flatten()
        .map(|bytes| bytes.iter().map(|b| format!("{:02x}", b)).collect());
    let overall_entropy = shannon_entropy(&data);

    Ok(BinaryImage {
        path: full_path.to_string(),
        file_name: file_name.to_string(),
        file_size,
        format,
        arch,
        is_64bit,
        little_endian,
        entry_point,
        image_base,
        data,
        sections,
        segments,
        symbols,
        exports,
        imports,
        plt_stubs,
        init_array,
        fini_array,
        security,
        overall_entropy,
        build_id,
        tls_callbacks,
        rich_header,
        relocations,
        resources,
        dynamic_tags,
        macho_function_starts,
        delayed_imports,
        version_info,
    })
}

fn rva_to_file_offset(
    sections: &[SectionInfo],
    image_base: u64,
    rva: u32,
    data_len: usize,
) -> Option<usize> {
    let va = image_base.checked_add(u64::from(rva))?;
    for s in sections {
        if s.file_size > 0 && va >= s.va && va < s.va.saturating_add(s.file_size) {
            let off = s.file_offset.checked_add(va - s.va)?;
            let idx = usize::try_from(off).ok()?;
            return (idx < data_len).then_some(idx);
        }
    }
    None
}

fn read_cstr_at(data: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = data.get(off..)?;
    let lim = slice.len().min(max_len);
    let mut end = 0;
    while end < lim && slice[end] != 0 {
        end += 1;
    }
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

#[allow(clippy::too_many_arguments)]
fn enrich_pe_metadata(
    data: &[u8],
    is_64: bool,
    image_base: u64,
    sections: &[SectionInfo],
    imports: &mut Vec<SymbolInfo>,
    exports: &mut Vec<SymbolInfo>,
    delayed_imports: &mut Vec<SymbolInfo>,
    tls_callbacks: &mut Vec<u64>,
    rich_header: &mut Vec<RichHeaderEntry>,
    relocations: &mut Vec<RelocationInfo>,
    resources: &mut Vec<ResourceInfo>,
    version_info: &mut FxHashMap<String, String>,
) {
    // 1. Rich header decoding
    if data.len() > 0x100 && &data[0..2] == b"MZ" {
        let e_lfanew = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
        if e_lfanew > 0x80 && e_lfanew <= data.len() {
            let stub = &data[0x80..e_lfanew];
            if let Some(rich_pos) = stub.windows(4).position(|w| w == b"Rich") {
                if rich_pos + 8 <= stub.len() {
                    let key = u32::from_le_bytes([
                        stub[rich_pos + 4],
                        stub[rich_pos + 5],
                        stub[rich_pos + 6],
                        stub[rich_pos + 7],
                    ]);
                    let dans_enc = u32::from_le_bytes(*b"DanS") ^ key;
                    let dans_bytes = dans_enc.to_le_bytes();
                    if let Some(dans_pos) = stub[..rich_pos].windows(4).position(|w| w == dans_bytes)
                    {
                        let entries_start = dans_pos + 16; // skip DanS + 3 zero padding dwords
                        if entries_start < rich_pos {
                            for chunk in stub[entries_start..rich_pos].chunks_exact(8) {
                                let comp_id = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ key;
                                let count = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]) ^ key;
                                if comp_id == 0 && count == 0 {
                                    continue;
                                }
                                let prod_id = (comp_id >> 16) as u16;
                                let build_id = (comp_id & 0xFFFF) as u16;
                                let tool_name = rich_prod_name(prod_id).to_string();
                                rich_header.push(RichHeaderEntry {
                                    comp_id,
                                    prod_id,
                                    build_id,
                                    count,
                                    tool_name,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // Extract DataDirectories from PE32 / PE64 optional header
    let data_dirs: Vec<(u32, u32)> = if is_64 {
        PeFile64::parse(data)
            .ok()
            .map(|p| {
                p.data_directories()
                    .iter()
                    .map(|d| (d.virtual_address.get(object::LittleEndian), d.size.get(object::LittleEndian)))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        PeFile32::parse(data)
            .ok()
            .map(|p| {
                p.data_directories()
                    .iter()
                    .map(|d| (d.virtual_address.get(object::LittleEndian), d.size.get(object::LittleEndian)))
                    .collect()
            })
            .unwrap_or_default()
    };

    let dir = |idx: usize| -> (u32, u32) { data_dirs.get(idx).copied().unwrap_or((0, 0)) };
    let ptr_sz = if is_64 { 8usize } else { 4usize };

    // 2. Export Table (index 0): ordinals & forwarders
    let (exp_rva, exp_sz) = dir(pe::IMAGE_DIRECTORY_ENTRY_EXPORT);
    if exp_rva != 0 && exp_sz >= 40 {
        if let Some(off) = rva_to_file_offset(sections, image_base, exp_rva, data.len()) {
            if off.checked_add(40).is_some_and(|e| e <= data.len()) {
                let ord_base = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]);
                let num_funcs = u32::from_le_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]]) as usize;
                let num_names = u32::from_le_bytes([data[off + 24], data[off + 25], data[off + 26], data[off + 27]]) as usize;
                let funcs_rva = u32::from_le_bytes([data[off + 28], data[off + 29], data[off + 30], data[off + 31]]);
                let names_rva = u32::from_le_bytes([data[off + 32], data[off + 33], data[off + 34], data[off + 35]]);
                let ords_rva = u32::from_le_bytes([data[off + 36], data[off + 37], data[off + 38], data[off + 39]]);

                if let (Some(foff), Some(noff), Some(ooff)) = (
                    rva_to_file_offset(sections, image_base, funcs_rva, data.len()),
                    rva_to_file_offset(sections, image_base, names_rva, data.len()),
                    rva_to_file_offset(sections, image_base, ords_rva, data.len()),
                ) {
                    let limit = num_names.min(65536);
                    for i in 0..limit {
                        let Some(n_pos) = i.checked_mul(4).and_then(|d| noff.checked_add(d)) else {
                            break;
                        };
                        let Some(o_pos) = i.checked_mul(2).and_then(|d| ooff.checked_add(d)) else {
                            break;
                        };
                        if n_pos.checked_add(4).is_none_or(|e| e > data.len())
                            || o_pos.checked_add(2).is_none_or(|e| e > data.len())
                        {
                            break;
                        }
                        let name_rva = u32::from_le_bytes([data[n_pos], data[n_pos + 1], data[n_pos + 2], data[n_pos + 3]]);
                        let ord_idx = u16::from_le_bytes([data[o_pos], data[o_pos + 1]]) as usize;
                        if ord_idx >= num_funcs {
                            continue;
                        }
                        let Some(f_pos) = ord_idx.checked_mul(4).and_then(|d| foff.checked_add(d)) else {
                            continue;
                        };
                        if f_pos.checked_add(4).is_none_or(|e| e > data.len()) {
                            continue;
                        }
                        let fn_rva = u32::from_le_bytes([data[f_pos], data[f_pos + 1], data[f_pos + 2], data[f_pos + 3]]);
                        let Some(name_off) = rva_to_file_offset(sections, image_base, name_rva, data.len()) else {
                            continue;
                        };
                        let Some(exp_name) = read_cstr_at(data, name_off, 256) else {
                            continue;
                        };
                        let ordinal = ord_base.saturating_add(ord_idx as u32);
                        let is_forwarder = fn_rva >= exp_rva && fn_rva < exp_rva.saturating_add(exp_sz);
                        let forwarder = if is_forwarder {
                            rva_to_file_offset(sections, image_base, fn_rva, data.len())
                                .and_then(|fo| read_cstr_at(data, fo, 256))
                        } else {
                            None
                        };
                        let va = if is_forwarder {
                            0
                        } else {
                            image_base.saturating_add(u64::from(fn_rva))
                        };
                        if let Some(existing) = exports.iter_mut().find(|e| e.name == exp_name) {
                            existing.ordinal = Some(ordinal);
                            if forwarder.is_some() {
                                existing.forwarder = forwarder;
                            }
                        } else {
                            let demangled = demangle_symbol(&exp_name);
                            exports.push(SymbolInfo {
                                name: exp_name,
                                demangled,
                                va,
                                size: 0,
                                kind: SymbolKind::Export,
                                library: None,
                                section_index: None,
                                forwarder,
                                ordinal: Some(ordinal),
                                is_delayed_import: false,
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. Import Table (index 1): resolve IAT thunk VAs!
    let (imp_rva, imp_sz) = dir(pe::IMAGE_DIRECTORY_ENTRY_IMPORT);
    if imp_rva != 0 && imp_sz >= 20 {
        if let Some(mut desc_off) = rva_to_file_offset(sections, image_base, imp_rva, data.len()) {
            let mut iat_by_name: FxHashMap<(String, String), (u64, Option<u32>)> = FxHashMap::default();
            for _ in 0..4096 {
                if desc_off.checked_add(20).is_none_or(|e| e > data.len()) {
                    break;
                }
                let orig_ft = u32::from_le_bytes([data[desc_off], data[desc_off + 1], data[desc_off + 2], data[desc_off + 3]]);
                let name_rva = u32::from_le_bytes([data[desc_off + 12], data[desc_off + 13], data[desc_off + 14], data[desc_off + 15]]);
                let first_thunk = u32::from_le_bytes([data[desc_off + 16], data[desc_off + 17], data[desc_off + 18], data[desc_off + 19]]);
                desc_off = desc_off.saturating_add(20);
                if orig_ft == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                let dll_name = rva_to_file_offset(sections, image_base, name_rva, data.len())
                    .and_then(|o| read_cstr_at(data, o, 256))
                    .unwrap_or_default();
                let ilt_rva = if orig_ft != 0 { orig_ft } else { first_thunk };
                let Some(mut thunk_off) = rva_to_file_offset(sections, image_base, ilt_rva, data.len()) else {
                    continue;
                };
                for idx in 0..16384u64 {
                    if thunk_off.checked_add(ptr_sz).is_none_or(|e| e > data.len()) {
                        break;
                    }
                    let val = if is_64 {
                        u64::from_le_bytes(data[thunk_off..thunk_off + 8].try_into().unwrap_or([0; 8]))
                    } else {
                        u64::from(u32::from_le_bytes(
                            data[thunk_off..thunk_off + 4].try_into().unwrap_or([0; 4]),
                        ))
                    };
                    thunk_off = thunk_off.saturating_add(ptr_sz);
                    if val == 0 {
                        break;
                    }
                    let iat_va = image_base
                        .saturating_add(u64::from(first_thunk))
                        .saturating_add(idx.saturating_mul(ptr_sz as u64));
                    let ord_flag = if is_64 { 1u64 << 63 } else { 1u64 << 31 };
                    if (val & ord_flag) != 0 {
                        let ord = (val & 0xFFFF) as u32;
                        let name = format!("Ordinal_{ord}");
                        iat_by_name.insert((dll_name.clone(), name), (iat_va, Some(ord)));
                    } else if let Some(hint_off) =
                        rva_to_file_offset(sections, image_base, val as u32, data.len())
                    {
                        if let Some(name_off) = hint_off.checked_add(2) {
                            if let Some(fn_name) = read_cstr_at(data, name_off, 256) {
                                let hint = if name_off <= data.len() {
                                    Some(u32::from(u16::from_le_bytes([
                                        data[hint_off],
                                        data[hint_off + 1],
                                    ])))
                                } else {
                                    None
                                };
                                iat_by_name.insert((dll_name.clone(), fn_name), (iat_va, hint));
                            }
                        }
                    }
                }
            }
            for imp in imports.iter_mut() {
                let lib = imp.library.clone().unwrap_or_default();
                if let Some(&(va, ord)) = iat_by_name.get(&(lib, imp.name.clone())) {
                    imp.va = va;
                    if imp.ordinal.is_none() {
                        imp.ordinal = ord;
                    }
                }
            }
        }
    }

    // 4. Delay-Load Imports (index 13)
    let (dly_rva, dly_sz) = dir(pe::IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
    if dly_rva != 0 && dly_sz >= 32 {
        if let Some(mut off) = rva_to_file_offset(sections, image_base, dly_rva, data.len()) {
            for _ in 0..512 {
                if off.checked_add(32).is_none_or(|e| e > data.len()) {
                    break;
                }
                let attrs = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
                let dll_rva_raw = u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
                let iat_raw = u32::from_le_bytes([data[off + 12], data[off + 13], data[off + 14], data[off + 15]]);
                let int_raw = u32::from_le_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]);
                off = off.saturating_add(32);
                if dll_rva_raw == 0 || int_raw == 0 {
                    break;
                }
                let is_rva = (attrs & 1) != 0;
                let to_rva = |v: u32| -> u32 {
                    if is_rva {
                        v
                    } else {
                        v.saturating_sub(image_base as u32)
                    }
                };
                let dll_name = rva_to_file_offset(sections, image_base, to_rva(dll_rva_raw), data.len())
                    .and_then(|o| read_cstr_at(data, o, 256))
                    .unwrap_or_else(|| "<delay>".into());
                let iat_rva = to_rva(iat_raw);
                let Some(mut thunk_off) =
                    rva_to_file_offset(sections, image_base, to_rva(int_raw), data.len())
                else {
                    continue;
                };
                for idx in 0..4096u64 {
                    if thunk_off.checked_add(ptr_sz).is_none_or(|e| e > data.len()) {
                        break;
                    }
                    let val = if is_64 {
                        u64::from_le_bytes(data[thunk_off..thunk_off + 8].try_into().unwrap_or([0; 8]))
                    } else {
                        u64::from(u32::from_le_bytes(
                            data[thunk_off..thunk_off + 4].try_into().unwrap_or([0; 4]),
                        ))
                    };
                    thunk_off = thunk_off.saturating_add(ptr_sz);
                    if val == 0 {
                        break;
                    }
                    let iat_va = image_base
                        .saturating_add(u64::from(iat_rva))
                        .saturating_add(idx.saturating_mul(ptr_sz as u64));
                    let ord_flag = if is_64 { 1u64 << 63 } else { 1u64 << 31 };
                    let (fn_name, ordinal) = if (val & ord_flag) != 0 {
                        let o = (val & 0xFFFF) as u32;
                        (format!("Ordinal_{o}"), Some(o))
                    } else if let Some(hoff) =
                        rva_to_file_offset(sections, image_base, to_rva(val as u32), data.len())
                    {
                        match hoff.checked_add(2).and_then(|no| read_cstr_at(data, no, 256)) {
                            Some(n) => (n, None),
                            None => continue,
                        }
                    } else {
                        continue;
                    };
                    let demangled = demangle_symbol(&fn_name);
                    delayed_imports.push(SymbolInfo {
                        name: fn_name,
                        demangled,
                        va: iat_va,
                        size: 0,
                        kind: SymbolKind::Import,
                        library: Some(dll_name.clone()),
                        section_index: None,
                        forwarder: None,
                        ordinal,
                        is_delayed_import: true,
                    });
                }
            }
        }
    }

    // 5. TLS Callbacks (index 9)
    let (tls_rva, tls_sz) = dir(pe::IMAGE_DIRECTORY_ENTRY_TLS);
    if tls_rva != 0 && tls_sz >= if is_64 { 40 } else { 24 } {
        if let Some(off) = rva_to_file_offset(sections, image_base, tls_rva, data.len()) {
            let cb_va = if is_64 && off.checked_add(32).is_some_and(|e| e <= data.len()) {
                u64::from_le_bytes(data[off + 24..off + 32].try_into().unwrap_or([0; 8]))
            } else if !is_64 && off.checked_add(16).is_some_and(|e| e <= data.len()) {
                u64::from(u32::from_le_bytes(
                    data[off + 12..off + 16].try_into().unwrap_or([0; 4]),
                ))
            } else {
                0
            };
            if cb_va > image_base {
                if let Ok(cb_rva) = u32::try_from(cb_va - image_base) {
                    if let Some(mut coff) = rva_to_file_offset(sections, image_base, cb_rva, data.len())
                    {
                        for _ in 0..64 {
                            if coff.checked_add(ptr_sz).is_none_or(|e| e > data.len()) {
                                break;
                            }
                            let entry = if is_64 {
                                u64::from_le_bytes(
                                    data[coff..coff + 8].try_into().unwrap_or([0; 8]),
                                )
                            } else {
                                u64::from(u32::from_le_bytes(
                                    data[coff..coff + 4].try_into().unwrap_or([0; 4]),
                                ))
                            };
                            coff = coff.saturating_add(ptr_sz);
                            if entry == 0 {
                                break;
                            }
                            tls_callbacks.push(entry);
                        }
                    }
                }
            }
        }
    }

    // 6. Base Relocations (index 5)
    let (rel_rva, rel_sz) = dir(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if rel_rva != 0 && rel_sz >= 8 {
        if let Some(base_off) = rva_to_file_offset(sections, image_base, rel_rva, data.len()) {
            let end_off = base_off.saturating_add(rel_sz as usize).min(data.len());
            let mut off = base_off;
            while off.checked_add(8).is_some_and(|e| e <= end_off) && relocations.len() < 32768 {
                let page_rva = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
                let block_sz = u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]) as usize;
                let Some(block_end) = off.checked_add(block_sz) else {
                    break;
                };
                if block_sz < 8 || block_end > end_off {
                    break;
                }
                for entry in data[off + 8..block_end].chunks_exact(2) {
                    let word = u16::from_le_bytes([entry[0], entry[1]]);
                    let ty = word >> 12;
                    let delta = word & 0x0FFF;
                    if ty == 0 {
                        continue; // IMAGE_REL_BASED_ABSOLUTE padding
                    }
                    let kind = match ty {
                        3 => "HIGHLOW",
                        10 => "DIR64",
                        1 => "HIGH",
                        2 => "LOW",
                        _ => "REL",
                    };
                    relocations.push(RelocationInfo {
                        va: image_base
                            .saturating_add(u64::from(page_rva))
                            .saturating_add(u64::from(delta)),
                        kind: kind.to_string(),
                        symbol: None,
                        addend: 0,
                    });
                    if relocations.len() >= 32768 {
                        break;
                    }
                }
                off = block_end;
            }
        }
    }

    // 7. Resources & Version Info (index 2)
    let (res_rva, res_sz) = dir(pe::IMAGE_DIRECTORY_ENTRY_RESOURCE);
    if res_rva != 0 && res_sz >= 16 {
        if let Some(root_off) = rva_to_file_offset(sections, image_base, res_rva, data.len()) {
            parse_pe_resources(data, sections, image_base, root_off, resources, version_info);
        }
    }
}

fn parse_pe_resources(
    data: &[u8],
    sections: &[SectionInfo],
    image_base: u64,
    root_off: usize,
    resources: &mut Vec<ResourceInfo>,
    version_info: &mut FxHashMap<String, String>,
) {
    if root_off.checked_add(16).is_none_or(|e| e > data.len()) {
        return;
    }
    let named_cnt = u16::from_le_bytes([data[root_off + 12], data[root_off + 13]]) as usize;
    let id_cnt = u16::from_le_bytes([data[root_off + 14], data[root_off + 15]]) as usize;
    let total = named_cnt.saturating_add(id_cnt).min(256);

    for i in 0..total {
        let Some(eoff) = root_off
            .checked_add(16)
            .and_then(|b| i.checked_mul(8).and_then(|d| b.checked_add(d)))
        else {
            break;
        };
        if eoff.checked_add(8).is_none_or(|e| e > data.len()) {
            break;
        }
        let id_or_name = u32::from_le_bytes([data[eoff], data[eoff + 1], data[eoff + 2], data[eoff + 3]]);
        let sub = u32::from_le_bytes([data[eoff + 4], data[eoff + 5], data[eoff + 6], data[eoff + 7]]);
        let kind = match id_or_name {
            1 => "RT_CURSOR",
            2 => "RT_BITMAP",
            3 => "RT_ICON",
            4 => "RT_MENU",
            5 => "RT_DIALOG",
            6 => "RT_STRING",
            10 => "RT_RCDATA",
            14 => "RT_GROUP_ICON",
            16 => "RT_VERSION",
            24 => "RT_MANIFEST",
            _ => "RT_CUSTOM",
        };
        if (sub & 0x8000_0000) == 0 {
            continue;
        }
        let Some(lvl2) = root_off.checked_add((sub & 0x7FFF_FFFF) as usize) else {
            continue;
        };
        if lvl2.checked_add(16).is_none_or(|e| e > data.len()) {
            continue;
        }
        let l2_named = u16::from_le_bytes([data[lvl2 + 12], data[lvl2 + 13]]) as usize;
        let l2_id = u16::from_le_bytes([data[lvl2 + 14], data[lvl2 + 15]]) as usize;
        for j in 0..l2_named.saturating_add(l2_id).min(64) {
            let Some(e2) = lvl2
                .checked_add(16)
                .and_then(|b| j.checked_mul(8).and_then(|d| b.checked_add(d)))
            else {
                break;
            };
            if e2.checked_add(8).is_none_or(|e| e > data.len()) {
                break;
            }
            let item_id = u32::from_le_bytes([data[e2], data[e2 + 1], data[e2 + 2], data[e2 + 3]]);
            let sub2 = u32::from_le_bytes([data[e2 + 4], data[e2 + 5], data[e2 + 6], data[e2 + 7]]);
            if (sub2 & 0x8000_0000) == 0 {
                continue;
            }
            let Some(lvl3) = root_off.checked_add((sub2 & 0x7FFF_FFFF) as usize) else {
                continue;
            };
            if lvl3.checked_add(24).is_none_or(|e| e > data.len()) {
                continue;
            }
            let lang = u32::from_le_bytes([data[lvl3 + 16], data[lvl3 + 17], data[lvl3 + 18], data[lvl3 + 19]]);
            let leaf_off_rel = u32::from_le_bytes([data[lvl3 + 20], data[lvl3 + 21], data[lvl3 + 22], data[lvl3 + 23]]);
            if (leaf_off_rel & 0x8000_0000) != 0 {
                continue;
            }
            let Some(leaf) = root_off.checked_add(leaf_off_rel as usize) else {
                continue;
            };
            if leaf.checked_add(16).is_none_or(|e| e > data.len()) {
                continue;
            }
            let data_rva = u32::from_le_bytes([data[leaf], data[leaf + 1], data[leaf + 2], data[leaf + 3]]);
            let data_sz = u32::from_le_bytes([data[leaf + 4], data[leaf + 5], data[leaf + 6], data[leaf + 7]]);
            let file_off = rva_to_file_offset(sections, image_base, data_rva, data.len()).unwrap_or(0);
            resources.push(ResourceInfo {
                kind: kind.to_string(),
                name: format!("#{}", item_id & 0x7FFF_FFFF),
                offset: file_off as u64,
                size: data_sz,
                language: lang,
            });
            if id_or_name == 16 && file_off > 0 {
                if let Some(end) = file_off.checked_add(data_sz as usize) {
                    if end <= data.len() {
                        extract_version_strings(&data[file_off..end], version_info);
                    }
                }
            }
        }
    }
}

fn extract_version_strings(blob: &[u8], out: &mut FxHashMap<String, String>) {
    // Parse standard UTF-16LE VS_VERSION_INFO key/value pairs
    let keys = [
        "CompanyName",
        "FileDescription",
        "FileVersion",
        "InternalName",
        "LegalCopyright",
        "OriginalFilename",
        "ProductName",
        "ProductVersion",
    ];
    for key in keys {
        let mut pat = Vec::with_capacity((key.len() + 1) * 2);
        for b in key.bytes() {
            pat.push(b);
            pat.push(0);
        }
        pat.push(0);
        pat.push(0);
        if let Some(pos) = blob.windows(pat.len()).position(|w| w == pat.as_slice()) {
            let mut val_start = pos + pat.len();
            // DWORD align relative to blob start
            while val_start % 4 != 0 && val_start < blob.len() {
                val_start += 1;
            }
            let mut chars = Vec::new();
            let mut cur = val_start;
            while cur + 1 < blob.len() {
                let u = u16::from_le_bytes([blob[cur], blob[cur + 1]]);
                if u == 0 {
                    break;
                }
                if (0x20..=0x7E).contains(&u) {
                    chars.push(u as u8 as char);
                }
                cur += 2;
                if chars.len() >= 128 {
                    break;
                }
            }
            if !chars.is_empty() {
                out.insert(key.to_string(), chars.into_iter().collect());
            }
        }
    }
}

fn rich_prod_name(prod_id: u16) -> &'static str {
    match prod_id {
        0 => "Unknown",
        1 => "Import0",
        2..=15 => "Linker/MasM",
        0x5D..=0x60 => "VS2003/VC7",
        0x83..=0x95 => "VS2008/VC9",
        0xAA..=0xC0 => "VS2010/VC10",
        0xC9..=0xE0 => "VS2012/VC11",
        0xE1..=0xFF => "VS2013-2015",
        0x100..=0x10F => "VS2017-2022/MSVC",
        _ => "MSVC Toolchain",
    }
}

fn extract_elf_dynamic_and_relocs(
    data: &[u8],
    is_64: bool,
    dynamic_tags: &mut Vec<DynamicTagInfo>,
    relocations: &mut Vec<RelocationInfo>,
    init_array: &mut Vec<u64>,
    fini_array: &mut Vec<u64>,
) {
    if is_64 {
        let Ok(elf) = ElfFile64::<Endianness>::parse(data) else {
            return;
        };
        let endian = elf.endian();
        let dynstr = elf
            .section_by_name(".dynstr")
            .and_then(|s| s.data().ok())
            .unwrap_or(&[]);

        if let Some(dyn_sec) = elf.section_by_name(".dynamic") {
            if let Ok(dyn_bytes) = dyn_sec.data() {
                let entry_sz = std::mem::size_of::<elf::Dyn64<Endianness>>();
                for chunk in dyn_bytes.chunks_exact(entry_sz) {
                    let d: elf::Dyn64<Endianness> =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                    let tag = d.d_tag.get(endian);
                    let val = d.d_val.get(endian);
                    if tag == 0 {
                        break;
                    }
                    let (tname, is_str) = elf_dyn_tag_name(tag);
                    let text = if is_str {
                        read_cstr_at(dynstr, val as usize, 256)
                    } else {
                        None
                    };
                    if tag == u64::from(elf::DT_INIT) && val != 0 && !init_array.contains(&val) {
                        init_array.push(val);
                    } else if tag == u64::from(elf::DT_FINI) && val != 0 && !fini_array.contains(&val)
                    {
                        fini_array.push(val);
                    }
                    dynamic_tags.push(DynamicTagInfo {
                        tag: tname.to_string(),
                        value: val,
                        text,
                    });
                }
            }
        }

        // Dynamic symbol table indexed by true ELF symbol index
        let mut dynsym_by_idx: FxHashMap<usize, String> = FxHashMap::default();
        for sym in elf.dynamic_symbols() {
            if let Ok(name) = sym.name() {
                dynsym_by_idx.insert(sym.index().0, name.to_string());
            }
        }
        for sec_name in [".rela.dyn", ".rela.plt"] {
            if let Some(rela_sec) = elf.section_by_name(sec_name) {
                if let Ok(rdata) = rela_sec.data() {
                    let esz = std::mem::size_of::<elf::Rela64<Endianness>>();
                    for chunk in rdata.chunks_exact(esz) {
                        if relocations.len() >= 32768 {
                            break;
                        }
                        let r: elf::Rela64<Endianness> =
                            unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                        let sym_idx = r.r_sym(endian, false) as usize;
                        let r_type = r.r_type(endian, false);
                        relocations.push(RelocationInfo {
                            va: r.r_offset.get(endian),
                            kind: format!("R_TYPE_{r_type}"),
                            symbol: dynsym_by_idx.get(&sym_idx).filter(|s| !s.is_empty()).cloned(),
                            addend: r.r_addend.get(endian),
                        });
                    }
                }
            }
        }
    } else {
        let Ok(elf) = ElfFile32::<Endianness>::parse(data) else {
            return;
        };
        let endian = elf.endian();
        let dynstr = elf
            .section_by_name(".dynstr")
            .and_then(|s| s.data().ok())
            .unwrap_or(&[]);

        if let Some(dyn_sec) = elf.section_by_name(".dynamic") {
            if let Ok(dyn_bytes) = dyn_sec.data() {
                let entry_sz = std::mem::size_of::<elf::Dyn32<Endianness>>();
                for chunk in dyn_bytes.chunks_exact(entry_sz) {
                    let d: elf::Dyn32<Endianness> =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                    let tag = u64::from(d.d_tag.get(endian));
                    let val = u64::from(d.d_val.get(endian));
                    if tag == 0 {
                        break;
                    }
                    let (tname, is_str) = elf_dyn_tag_name(tag);
                    let text = if is_str {
                        read_cstr_at(dynstr, val as usize, 256)
                    } else {
                        None
                    };
                    if tag == u64::from(elf::DT_INIT) && val != 0 && !init_array.contains(&val) {
                        init_array.push(val);
                    } else if tag == u64::from(elf::DT_FINI) && val != 0 && !fini_array.contains(&val)
                    {
                        fini_array.push(val);
                    }
                    dynamic_tags.push(DynamicTagInfo {
                        tag: tname.to_string(),
                        value: val,
                        text,
                    });
                }
            }
        }

        let mut dynsym_by_idx: FxHashMap<usize, String> = FxHashMap::default();
        for sym in elf.dynamic_symbols() {
            if let Ok(name) = sym.name() {
                dynsym_by_idx.insert(sym.index().0, name.to_string());
            }
        }
        for sec_name in [".rel.dyn", ".rel.plt"] {
            if let Some(rel_sec) = elf.section_by_name(sec_name) {
                if let Ok(rdata) = rel_sec.data() {
                    let esz = std::mem::size_of::<elf::Rel32<Endianness>>();
                    for chunk in rdata.chunks_exact(esz) {
                        if relocations.len() >= 32768 {
                            break;
                        }
                        let r: elf::Rel32<Endianness> =
                            unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                        let sym_idx = r.r_sym(endian) as usize;
                        let r_type = r.r_type(endian);
                        relocations.push(RelocationInfo {
                            va: u64::from(r.r_offset.get(endian)),
                            kind: format!("R_TYPE_{r_type}"),
                            symbol: dynsym_by_idx.get(&sym_idx).filter(|s| !s.is_empty()).cloned(),
                            addend: 0,
                        });
                    }
                }
            }
        }
        for sec_name in [".rela.dyn", ".rela.plt"] {
            if let Some(rela_sec) = elf.section_by_name(sec_name) {
                if let Ok(rdata) = rela_sec.data() {
                    let esz = std::mem::size_of::<elf::Rela32<Endianness>>();
                    for chunk in rdata.chunks_exact(esz) {
                        if relocations.len() >= 32768 {
                            break;
                        }
                        let r: elf::Rela32<Endianness> =
                            unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                        let sym_idx = r.r_sym(endian) as usize;
                        let r_type = r.r_type(endian);
                        relocations.push(RelocationInfo {
                            va: u64::from(r.r_offset.get(endian)),
                            kind: format!("R_TYPE_{r_type}"),
                            symbol: dynsym_by_idx.get(&sym_idx).filter(|s| !s.is_empty()).cloned(),
                            addend: i64::from(r.r_addend.get(endian)),
                        });
                    }
                }
            }
        }
    }
}

fn elf_dyn_tag_name(tag: u64) -> (&'static str, bool) {
    match tag as u32 {
        elf::DT_NEEDED => ("DT_NEEDED", true),
        elf::DT_SONAME => ("DT_SONAME", true),
        elf::DT_RPATH => ("DT_RPATH", true),
        elf::DT_RUNPATH => ("DT_RUNPATH", true),
        elf::DT_INIT => ("DT_INIT", false),
        elf::DT_FINI => ("DT_FINI", false),
        elf::DT_INIT_ARRAY => ("DT_INIT_ARRAY", false),
        elf::DT_FINI_ARRAY => ("DT_FINI_ARRAY", false),
        elf::DT_FLAGS => ("DT_FLAGS", false),
        elf::DT_FLAGS_1 => ("DT_FLAGS_1", false),
        elf::DT_BIND_NOW => ("DT_BIND_NOW", false),
        elf::DT_PLTGOT => ("DT_PLTGOT", false),
        elf::DT_GNU_HASH => ("DT_GNU_HASH", false),
        _ => ("DT_OTHER", false),
    }
}

fn extract_macho_function_starts(
    data: &[u8],
    is_64: bool,
    segments: &[SegmentInfo],
) -> Vec<u64> {
    let text_base = segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .map(|s| s.va)
        .unwrap_or(0);

    let (dataoff, datasize) = if is_64 {
        let Ok(m) = MachOFile64::<Endianness>::parse(data) else {
            return Vec::new();
        };
        let endian = m.endian();
        let mut found = None;
        if let Ok(mut cmds) = m.macho_header().load_commands(endian, data, 0) {
            while let Ok(Some(cmd)) = cmds.next() {
                if cmd.cmd() == macho::LC_FUNCTION_STARTS {
                    if let Ok(LoadCommandVariant::LinkeditData(ld)) = cmd.variant() {
                        found = Some((ld.dataoff.get(endian) as usize, ld.datasize.get(endian) as usize));
                        break;
                    }
                }
            }
        }
        match found {
            Some(v) => v,
            None => return Vec::new(),
        }
    } else {
        let Ok(m) = MachOFile32::<Endianness>::parse(data) else {
            return Vec::new();
        };
        let endian = m.endian();
        let mut found = None;
        if let Ok(mut cmds) = m.macho_header().load_commands(endian, data, 0) {
            while let Ok(Some(cmd)) = cmds.next() {
                if cmd.cmd() == macho::LC_FUNCTION_STARTS {
                    if let Ok(LoadCommandVariant::LinkeditData(ld)) = cmd.variant() {
                        found = Some((ld.dataoff.get(endian) as usize, ld.datasize.get(endian) as usize));
                        break;
                    }
                }
            }
        }
        match found {
            Some(v) => v,
            None => return Vec::new(),
        }
    };

    let Some(blob) = data.get(dataoff..dataoff.saturating_add(datasize)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = text_base;
    let mut i = 0usize;
    while i < blob.len() {
        let mut delta = 0u64;
        let mut shift = 0u32;
        while i < blob.len() {
            let b = blob[i];
            i += 1;
            delta |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
            if shift >= 64 {
                break;
            }
        }
        if delta == 0 {
            break;
        }
        cur = cur.wrapping_add(delta);
        out.push(cur);
    }
    out
}

fn extract_pointer_array(
    obj: &ObjFile<'_>,
    section_name: &str,
    is_64bit: bool,
) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(sec) = obj.section_by_name(section_name) else {
        return out;
    };
    let Ok(bytes) = sec.data() else {
        return out;
    };
    let little_endian = obj.is_little_endian();
    let step = if is_64bit { 8 } else { 4 };
    for chunk in bytes.chunks_exact(step) {
        let ptr = if is_64bit {
            let arr = chunk.try_into().unwrap_or([0; 8]);
            if little_endian {
                u64::from_le_bytes(arr)
            } else {
                u64::from_be_bytes(arr)
            }
        } else {
            let arr = chunk.try_into().unwrap_or([0; 4]);
            u64::from(if little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            })
        };
        if ptr != 0 && ptr != u64::MAX {
            out.push(ptr);
        }
    }
    out
}

fn extract_plt_stubs(
    data: &[u8],
    format: BinaryFormat,
    arch: &Architecture,
    sections: &[SectionInfo],
) -> Vec<PltStub> {
    let mut stubs = Vec::new();
    // Prefer `.plt.sec` (IBT/CET x64, no header) if present, else `.plt`
    let (plt_sec, has_header) = if let Some(s) = sections.iter().find(|s| s.name == ".plt.sec") {
        (s, false)
    } else if let Some(s) = sections.iter().find(|s| s.name == ".plt") {
        (s, true)
    } else {
        return stubs;
    };

    if format == BinaryFormat::Elf64 {
        let Ok(elf) = ElfFile64::<Endianness>::parse(data) else {
            return stubs;
        };
        let endian = elf.endian();
        // Map by TRUE ELF symbol index (fixes off-by-one from STN_UNDEF!)
        let mut sym_by_idx: FxHashMap<usize, String> = FxHashMap::default();
        for s in elf.dynamic_symbols() {
            if let Ok(name) = s.name() {
                sym_by_idx.insert(s.index().0, name.to_string());
            }
        }
        let (header_sz, stub_sz) = if !has_header {
            (0u64, 16u64)
        } else {
            match arch {
                Architecture::AArch64 => (32u64, 16u64),
                Architecture::X86_64 => (16u64, 16u64),
                _ => (16u64, 16u64),
            }
        };
        if let Some(rela_sec) = elf.section_by_name(".rela.plt") {
            if let Ok(rela_data) = rela_sec.data() {
                let entry_sz = std::mem::size_of::<elf::Rela64<Endianness>>();
                for (idx, chunk) in rela_data.chunks_exact(entry_sz).enumerate() {
                    let rela: elf::Rela64<Endianness> =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                    let sym_idx = rela.r_sym(endian, false) as usize;
                    let name = sym_by_idx
                        .get(&sym_idx)
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| format!("plt_import_{idx}"));
                    let stub_va = plt_sec
                        .va
                        .saturating_add(header_sz)
                        .saturating_add((idx as u64).saturating_mul(stub_sz));
                    if stub_va < plt_sec.va.saturating_add(plt_sec.size) {
                        stubs.push(PltStub {
                            stub_va,
                            got_va: rela.r_offset.get(endian),
                            name,
                        });
                    }
                }
            }
        }
    } else if format == BinaryFormat::Elf32 {
        let Ok(elf) = ElfFile32::<Endianness>::parse(data) else {
            return stubs;
        };
        let endian = elf.endian();
        let mut sym_by_idx: FxHashMap<usize, String> = FxHashMap::default();
        for s in elf.dynamic_symbols() {
            if let Ok(name) = s.name() {
                sym_by_idx.insert(s.index().0, name.to_string());
            }
        }
        let (header_sz, stub_sz) = if !has_header {
            (0u64, 16u64)
        } else {
            match arch {
                Architecture::Arm32 => (20u64, 12u64),
                _ => (16u64, 16u64),
            }
        };
        if let Some(rel_sec) = elf.section_by_name(".rel.plt") {
            if let Ok(rel_data) = rel_sec.data() {
                let entry_sz = std::mem::size_of::<elf::Rel32<Endianness>>();
                for (idx, chunk) in rel_data.chunks_exact(entry_sz).enumerate() {
                    let rel: elf::Rel32<Endianness> =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                    let sym_idx = rel.r_sym(endian) as usize;
                    let name = sym_by_idx
                        .get(&sym_idx)
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or_else(|| format!("plt_import_{idx}"));
                    let stub_va = plt_sec
                        .va
                        .saturating_add(header_sz)
                        .saturating_add((idx as u64).saturating_mul(stub_sz));
                    if stub_va < plt_sec.va.saturating_add(plt_sec.size) {
                        stubs.push(PltStub {
                            stub_va,
                            got_va: u64::from(rel.r_offset.get(endian)),
                            name,
                        });
                    }
                }
            }
        }
    }
    stubs
}

fn detect_security(
    obj: &ObjFile<'_>,
    data: &[u8],
    format: BinaryFormat,
    imports: &[SymbolInfo],
    symbols: &[SymbolInfo],
) -> SecurityFlags {
    let mut flags = SecurityFlags::default();
    flags.stripped = obj.symbols().next().is_none();
    flags.stack_canary = imports.iter().chain(symbols.iter()).any(|s| {
        s.name.contains("__stack_chk_fail") || s.name.contains("__security_check_cookie")
    });
    flags.fortify = imports
        .iter()
        .any(|s| s.name.starts_with("__") && s.name.ends_with("_chk"));

    match format {
        BinaryFormat::Elf64 => {
            if let Ok(elf) = ElfFile64::<Endianness>::parse(data) {
                let endian = elf.endian();
                flags.pie = elf.elf_header().e_type.get(endian) == elf::ET_DYN;
                flags.aslr = flags.pie;
                let mut has_relro = false;
                let mut has_bind_now = false;
                for ph in elf.elf_program_headers() {
                    let p_type = ph.p_type(endian);
                    if p_type == elf::PT_GNU_STACK {
                        flags.nx = (ph.p_flags(endian) & elf::PF_X) == 0;
                    } else if p_type == elf::PT_GNU_RELRO {
                        has_relro = true;
                    }
                }
                if let Some(dyn_sec) = elf.section_by_name(".dynamic") {
                    if let Ok(dyn_bytes) = dyn_sec.data() {
                        let entry_sz = std::mem::size_of::<elf::Dyn64<Endianness>>();
                        for chunk in dyn_bytes.chunks_exact(entry_sz) {
                            let d: elf::Dyn64<Endianness> =
                                unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                            let tag = d.d_tag.get(endian);
                            if tag == u64::from(elf::DT_BIND_NOW)
                                || (tag == u64::from(elf::DT_FLAGS)
                                    && (d.d_val.get(endian) & u64::from(elf::DF_BIND_NOW)) != 0)
                                || (tag == u64::from(elf::DT_FLAGS_1)
                                    && (d.d_val.get(endian) & u64::from(elf::DF_1_NOW)) != 0)
                            {
                                has_bind_now = true;
                            }
                        }
                    }
                }
                flags.relro = match (has_relro, has_bind_now) {
                    (true, true) => RelroLevel::Full,
                    (true, false) => RelroLevel::Partial,
                    _ => RelroLevel::None,
                };
            }
        }
        BinaryFormat::Elf32 => {
            if let Ok(elf) = ElfFile32::<Endianness>::parse(data) {
                let endian = elf.endian();
                flags.pie = elf.elf_header().e_type.get(endian) == elf::ET_DYN;
                flags.aslr = flags.pie;
                let mut has_relro = false;
                let mut has_bind_now = false;
                for ph in elf.elf_program_headers() {
                    let p_type = ph.p_type(endian);
                    if p_type == elf::PT_GNU_STACK {
                        flags.nx = (ph.p_flags(endian) & elf::PF_X) == 0;
                    } else if p_type == elf::PT_GNU_RELRO {
                        has_relro = true;
                    }
                }
                if let Some(dyn_sec) = elf.section_by_name(".dynamic") {
                    if let Ok(dyn_bytes) = dyn_sec.data() {
                        let entry_sz = std::mem::size_of::<elf::Dyn32<Endianness>>();
                        for chunk in dyn_bytes.chunks_exact(entry_sz) {
                            let d: elf::Dyn32<Endianness> =
                                unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                            let tag = d.d_tag.get(endian);
                            if tag == elf::DT_BIND_NOW
                                || (tag == elf::DT_FLAGS
                                    && (d.d_val.get(endian) & elf::DF_BIND_NOW) != 0)
                                || (tag == elf::DT_FLAGS_1
                                    && (d.d_val.get(endian) & elf::DF_1_NOW) != 0)
                            {
                                has_bind_now = true;
                            }
                        }
                    }
                }
                flags.relro = match (has_relro, has_bind_now) {
                    (true, true) => RelroLevel::Full,
                    (true, false) => RelroLevel::Partial,
                    _ => RelroLevel::None,
                };
            }
        }
        BinaryFormat::Pe64 => {
            if let Ok(pe_file) = PeFile64::parse(data) {
                let dll_chars = pe_file
                    .nt_headers()
                    .optional_header
                    .dll_characteristics
                    .get(object::LittleEndian);
                flags.aslr = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
                flags.pie = flags.aslr;
                flags.nx = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
                flags.cfg = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
                flags.high_entropy_va =
                    (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0;
                flags.authenticode = pe_file
                    .data_directories()
                    .get(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
                    .is_some_and(|d| d.size.get(object::LittleEndian) > 0);
            }
        }
        BinaryFormat::Pe32 => {
            if let Ok(pe_file) = PeFile32::parse(data) {
                let dll_chars = pe_file
                    .nt_headers()
                    .optional_header
                    .dll_characteristics
                    .get(object::LittleEndian);
                flags.aslr = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
                flags.pie = flags.aslr;
                flags.nx = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
                flags.cfg = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
                let no_seh = (dll_chars & pe::IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0;
                let has_load_cfg = pe_file
                    .data_directories()
                    .get(pe::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
                    .is_some_and(|d| d.size.get(object::LittleEndian) > 0);
                flags.safe_seh = no_seh || has_load_cfg;
                flags.authenticode = pe_file
                    .data_directories()
                    .get(pe::IMAGE_DIRECTORY_ENTRY_SECURITY)
                    .is_some_and(|d| d.size.get(object::LittleEndian) > 0);
            }
        }
        BinaryFormat::MachO64 => {
            if let Ok(m) = MachOFile64::<Endianness>::parse(data) {
                let mflags = m.macho_header().flags.get(m.endian());
                flags.pie = (mflags & macho::MH_PIE) != 0;
                flags.aslr = flags.pie;
                flags.nx = (mflags & macho::MH_ALLOW_STACK_EXECUTION) == 0;
            }
        }
        BinaryFormat::MachO32 => {
            if let Ok(m) = MachOFile32::<Endianness>::parse(data) {
                let mflags = m.macho_header().flags.get(m.endian());
                flags.pie = (mflags & macho::MH_PIE) != 0;
                flags.aslr = flags.pie;
                flags.nx = (mflags & macho::MH_ALLOW_STACK_EXECUTION) == 0;
            }
        }
        _ => {}
    }

    flags
}
