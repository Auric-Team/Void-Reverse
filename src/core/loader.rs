use crate::core::types::{
    Architecture, BinaryFormat, BinaryImage, PltStub, RelroLevel, SectionInfo, SecurityFlags,
    SegmentInfo, SymbolInfo, SymbolKind,
};
use anyhow::{Context, Result};
use memmap2::Mmap;
use object::elf;
use object::pe;
use object::read::elf::{ElfFile32, ElfFile64, ProgramHeader};
use object::read::pe::{PeFile32, PeFile64};
use object::{
    Architecture as ObjArch, Endianness, File as ObjFile, Object, ObjectSection, ObjectSegment,
    ObjectSymbol, SectionFlags, SegmentFlags, SymbolKind as ObjSymKind,
};
use rayon::prelude::*;
use std::fs::File;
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
    let file = File::open(path)
        .with_context(|| format!("failed to open binary {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat binary {}", path.display()))?;
    if meta.len() == 0 {
        anyhow::bail!("binary {} is empty (0 bytes)", path.display());
    }
    let mmap = unsafe { Mmap::map(&file) }
        .with_context(|| format!("failed to mmap binary {}", path.display()))?;
    let data = Arc::new(mmap.to_vec());
    let file_size = data.len() as u64;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let obj = ObjFile::parse(&data[..])
        .with_context(|| format!("failed to parse binary headers for {}", path.display()))?;

    let format = map_format(&obj);
    let arch = map_arch(obj.architecture());
    let is_64bit = obj.is_64();
    let little_endian = obj.endianness() == Endianness::Little;
    let entry_point = obj.entry();
    let image_base = obj.relative_address_base();

    let raw_sections: Vec<_> = obj.sections().collect();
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
                SectionFlags::MachO { flags } => (true, true, false, u64::from(flags)),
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
        let info = SymbolInfo {
            name: name.to_string(),
            demangled: None,
            va: sym.address(),
            size: sym.size(),
            kind,
            library: None,
            section_index: sym.section_index().map(|i| i.0),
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
                exports.push(SymbolInfo {
                    name,
                    demangled: None,
                    va: exp.address(),
                    size: 0,
                    kind: SymbolKind::Export,
                    library: None,
                    section_index: None,
                });
            }
        }
    }

    if let Ok(obj_imports) = obj.imports() {
        for imp in obj_imports {
            let name = String::from_utf8_lossy(imp.name()).to_string();
            let lib = String::from_utf8_lossy(imp.library()).to_string();
            if !name.is_empty() && !imports.iter().any(|i| i.name == name) {
                imports.push(SymbolInfo {
                    name,
                    demangled: None,
                    va: 0,
                    size: 0,
                    kind: SymbolKind::Import,
                    library: if lib.is_empty() { None } else { Some(lib) },
                    section_index: None,
                });
            }
        }
    }

    exports.sort_by_key(|s| s.va);
    exports.dedup_by(|a, b| a.va == b.va && a.name == b.name);

    let plt_stubs = extract_plt_stubs(&data, format, &arch, &sections);
    let init_array = extract_pointer_array(&obj, &data, ".init_array", is_64bit);
    let fini_array = extract_pointer_array(&obj, &data, ".fini_array", is_64bit);
    let security = detect_security(&obj, &data, format, &imports, &symbols);
    let build_id = obj
        .build_id()
        .ok()
        .flatten()
        .map(|bytes| bytes.iter().map(|b| format!("{:02x}", b)).collect());
    let overall_entropy = shannon_entropy(&data);

    Ok(BinaryImage {
        path: path.display().to_string(),
        file_name,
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
    })
}

fn extract_pointer_array(
    obj: &ObjFile<'_>,
    _data: &[u8],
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
    let step = if is_64bit { 8 } else { 4 };
    for chunk in bytes.chunks_exact(step) {
        let ptr = if is_64bit {
            u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8]))
        } else {
            u64::from(u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4])))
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
    let Some(plt_sec) = sections.iter().find(|s| s.name == ".plt") else {
        return stubs;
    };
    if format == BinaryFormat::Elf64 {
        let Ok(elf) = ElfFile64::<object::Endianness>::parse(data) else {
            return stubs;
        };
        let endian = elf.endian();
        let dynsyms = elf.dynamic_symbols();
        let sym_names: Vec<String> = dynsyms
            .map(|s| s.name().unwrap_or("").to_string())
            .collect();
        // AArch64 PLT: 32-byte header, 16-byte stubs; x86_64 PLT: 16-byte header, 16-byte stubs
        let (header_sz, stub_sz) = match arch {
            Architecture::AArch64 => (32u64, 16u64),
            Architecture::X86_64 => (16u64, 16u64),
            _ => (16u64, 16u64),
        };
        if let Some(rela_sec) = elf.section_by_name(".rela.plt") {
            if let Ok(rela_data) = rela_sec.data() {
                let entry_sz = std::mem::size_of::<elf::Rela64<object::Endianness>>();
                for (idx, chunk) in rela_data.chunks_exact(entry_sz).enumerate() {
                    let rela: elf::Rela64<object::Endianness> =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                    let sym_idx = rela.r_sym(endian, false) as usize;
                    let name = sym_names
                        .get(sym_idx)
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
        let Ok(elf) = ElfFile32::<object::Endianness>::parse(data) else {
            return stubs;
        };
        let endian = elf.endian();
        let sym_names: Vec<String> = elf
            .dynamic_symbols()
            .map(|s| s.name().unwrap_or("").to_string())
            .collect();
        if let Some(rel_sec) = elf.section_by_name(".rel.plt") {
            if let Ok(rel_data) = rel_sec.data() {
                let entry_sz = std::mem::size_of::<elf::Rel32<object::Endianness>>();
                for (idx, chunk) in rel_data.chunks_exact(entry_sz).enumerate() {
                    let rel: elf::Rel32<object::Endianness> =
                        unsafe { std::ptr::read_unaligned(chunk.as_ptr() as *const _) };
                    let sym_idx = rel.r_sym(endian) as usize;
                    let name = sym_names
                        .get(sym_idx)
                        .cloned()
                        .unwrap_or_else(|| format!("plt_import_{idx}"));
                    let stub_va = plt_sec
                        .va
                        .saturating_add(16)
                        .saturating_add((idx as u64).saturating_mul(16));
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

    match format {
        BinaryFormat::Elf64 => {
            if let Ok(elf) = ElfFile64::<object::Endianness>::parse(data) {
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
                        let entry_sz = std::mem::size_of::<elf::Dyn64<object::Endianness>>();
                        for chunk in dyn_bytes.chunks_exact(entry_sz) {
                            let d: elf::Dyn64<object::Endianness> =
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
            if let Ok(elf) = ElfFile32::<object::Endianness>::parse(data) {
                let endian = elf.endian();
                flags.pie = elf.elf_header().e_type.get(endian) == elf::ET_DYN;
                flags.aslr = flags.pie;
                for ph in elf.elf_program_headers() {
                    let p_type = ph.p_type(endian);
                    if p_type == elf::PT_GNU_STACK {
                        flags.nx = (ph.p_flags(endian) & elf::PF_X) == 0;
                    } else if p_type == elf::PT_GNU_RELRO {
                        flags.relro = RelroLevel::Partial;
                    }
                }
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
            }
        }
        _ => {}
    }

    flags
}
