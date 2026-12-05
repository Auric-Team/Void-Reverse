use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Architecture {
    AArch64,
    Arm32,
    X86_64,
    X86,
    Unknown(String),
}

impl Architecture {
    pub fn display_name(&self) -> &str {
        match self {
            Architecture::AArch64 => "AArch64 (ARM64)",
            Architecture::Arm32 => "ARM32 / Thumb",
            Architecture::X86_64 => "x86-64",
            Architecture::X86 => "x86 (32-bit)",
            Architecture::Unknown(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryFormat {
    Elf64,
    Elf32,
    Pe64,
    Pe32,
    MachO64,
    MachO32,
    Unknown,
}

impl BinaryFormat {
    pub fn display_name(&self) -> &'static str {
        match self {
            BinaryFormat::Elf64 => "ELF64",
            BinaryFormat::Elf32 => "ELF32",
            BinaryFormat::Pe64 => "PE32+ (64-bit)",
            BinaryFormat::Pe32 => "PE32 (32-bit)",
            BinaryFormat::MachO64 => "Mach-O 64",
            BinaryFormat::MachO32 => "Mach-O 32",
            BinaryFormat::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub va: u64,
    pub size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub flags: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub entropy: f64,
    pub entropy_windows: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentInfo {
    pub name: String,
    pub va: u64,
    pub mem_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SymbolKind {
    Export,
    Import,
    Local,
    Object,
    Tls,
    Section,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub name: String,
    pub demangled: Option<String>,
    pub va: u64,
    pub size: u64,
    pub kind: SymbolKind,
    pub library: Option<String>,
    pub section_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PltStub {
    pub stub_va: u64,
    pub got_va: u64,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelroLevel {
    None,
    Partial,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFlags {
    pub pie: bool,
    pub nx: bool,
    pub relro: RelroLevel,
    pub stack_canary: bool,
    pub aslr: bool,
    pub cfg: bool,
    pub stripped: bool,
}

impl Default for SecurityFlags {
    fn default() -> Self {
        Self {
            pie: false,
            nx: false,
            relro: RelroLevel::None,
            stack_canary: false,
            aslr: false,
            cfg: false,
            stripped: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BinaryImage {
    pub path: String,
    pub file_name: String,
    pub file_size: u64,
    pub format: BinaryFormat,
    pub arch: Architecture,
    pub is_64bit: bool,
    pub little_endian: bool,
    pub entry_point: u64,
    pub image_base: u64,
    pub data: Arc<Vec<u8>>,
    pub sections: Vec<SectionInfo>,
    pub segments: Vec<SegmentInfo>,
    pub symbols: Vec<SymbolInfo>,
    pub exports: Vec<SymbolInfo>,
    pub imports: Vec<SymbolInfo>,
    pub plt_stubs: Vec<PltStub>,
    pub init_array: Vec<u64>,
    pub fini_array: Vec<u64>,
    pub security: SecurityFlags,
    pub overall_entropy: f64,
    pub build_id: Option<String>,
}

impl BinaryImage {
    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for sec in &self.sections {
            if sec.file_size > 0 && va >= sec.va && va < sec.va.saturating_add(sec.file_size) {
                let off = sec.file_offset.checked_add(va - sec.va)?;
                let idx = usize::try_from(off).ok()?;
                if idx < self.data.len() {
                    return Some(idx);
                }
            }
        }
        for seg in &self.segments {
            if seg.file_size > 0 && va >= seg.va && va < seg.va.saturating_add(seg.file_size) {
                let off = seg.file_offset.checked_add(va - seg.va)?;
                let idx = usize::try_from(off).ok()?;
                if idx < self.data.len() {
                    return Some(idx);
                }
            }
        }
        None
    }

    pub fn offset_to_va(&self, offset: usize) -> Option<u64> {
        let off = u64::try_from(offset).ok()?;
        for sec in &self.sections {
            if sec.file_size > 0
                && off >= sec.file_offset
                && off < sec.file_offset.saturating_add(sec.file_size)
            {
                return sec.va.checked_add(off - sec.file_offset);
            }
        }
        for seg in &self.segments {
            if seg.file_size > 0
                && off >= seg.file_offset
                && off < seg.file_offset.saturating_add(seg.file_size)
            {
                return seg.va.checked_add(off - seg.file_offset);
            }
        }
        None
    }

    pub fn read_bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        let off = self.va_to_offset(va)?;
        self.data.get(off..off.checked_add(len)?)
    }

    pub fn read_u32_le(&self, va: u64) -> Option<u32> {
        let b = self.read_bytes(va, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64_le(&self, va: u64) -> Option<u64> {
        let b = self.read_bytes(va, 8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_cstr(&self, va: u64, max_len: usize) -> Option<String> {
        let off = self.va_to_offset(va)?;
        let slice = self.data.get(off..)?;
        let limit = slice.len().min(max_len);
        let mut end = 0;
        while end < limit && slice[end] != 0 {
            let c = slice[end];
            if !(c == b'\t' || c == b'\n' || c == b'\r' || (0x20..=0x7e).contains(&c)) {
                return None;
            }
            end += 1;
        }
        if end == 0 || end >= limit {
            return None;
        }
        String::from_utf8(slice[..end].to_vec()).ok()
    }

    pub fn section_at_va(&self, va: u64) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|s| s.size > 0 && va >= s.va && va < s.va.saturating_add(s.size))
    }

    pub fn section_at_offset(&self, offset: usize) -> Option<&SectionInfo> {
        let off = offset as u64;
        self.sections
            .iter()
            .find(|s| s.file_size > 0 && off >= s.file_offset && off < s.file_offset + s.file_size)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InsnKind {
    Normal,
    Call,
    Branch,
    CondBranch,
    Return,
    Nop,
    System,
    DataTransfer,
    Arithmetic,
    Invalid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemOperand {
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: i64,
    pub disp: i64,
    pub size_bytes: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Instruction {
    pub va: u64,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub kind: InsnKind,
    pub branch_target: Option<u64>,
    pub mem_ref: Option<u64>,
    pub mem_operand: Option<MemOperand>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    Fallthrough,
    TrueBranch,
    FalseBranch,
    Unconditional,
    Indirect,
    SwitchCase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgEdge {
    pub from_block: usize,
    pub to_block: usize,
    pub to_va: u64,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: usize,
    pub start_va: u64,
    pub end_va: u64,
    pub insns: Vec<Instruction>,
    pub succs: Vec<CfgEdge>,
    pub preds: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgGraph {
    pub function_va: u64,
    pub blocks: Vec<BasicBlock>,
    pub cyclomatic_complexity: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FunctionSource {
    Export,
    EhFrame,
    Pdata,
    MachOStart,
    Symbol,
    InitFini,
    Plt,
    PrologueScan,
    GapBlock,
    CallTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionInfo {
    pub va: u64,
    pub end_va: u64,
    pub size: u64,
    pub name: String,
    pub is_export: bool,
    pub is_import_stub: bool,
    pub source: FunctionSource,
    pub insn_count: usize,
    pub block_count: usize,
    pub cyclomatic_complexity: usize,
    pub callers: Vec<u64>,
    pub callees: Vec<u64>,
    pub string_refs: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum XrefKind {
    Call,
    Jump,
    CondJump,
    DataRead,
    DataWrite,
    AddressLoad,
    StringRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrefEntry {
    pub from_va: u64,
    pub from_func_va: Option<u64>,
    pub to_va: u64,
    pub kind: XrefKind,
    pub insn_text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringEntry {
    pub va: u64,
    pub value: String,
    pub encoding: StringEncoding,
    pub section: String,
    pub xref_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AobMatch {
    pub va: u64,
    pub file_offset: usize,
    pub section: String,
    pub function_va: Option<u64>,
    pub matched_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BytePatch {
    pub va: u64,
    pub original: Vec<u8>,
    pub patched: Vec<u8>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectAnnotations {
    pub binary_path: String,
    pub renames: FxHashMap<u64, String>,
    pub comments: FxHashMap<u64, String>,
    pub bookmarks: Vec<u64>,
    pub patches: Vec<BytePatch>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnalysisStage {
    Loading,
    Functions,
    Disassembling,
    Cfg,
    Xrefs,
    Strings,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisProgress {
    pub stage: AnalysisStage,
    pub percent: f32,
    pub message: String,
    pub functions_found: usize,
    pub strings_found: usize,
    pub xrefs_found: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisLogEntry {
    pub timestamp_ms: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct AnalysisResult {
    pub image: Arc<BinaryImage>,
    pub functions: Vec<FunctionInfo>,
    pub func_index_by_va: FxHashMap<u64, usize>,
    pub cfgs: FxHashMap<u64, CfgGraph>,
    pub disasm_by_func: FxHashMap<u64, Vec<Instruction>>,
    pub xrefs_to: FxHashMap<u64, Vec<XrefEntry>>,
    pub xrefs_from: FxHashMap<u64, Vec<XrefEntry>>,
    pub strings: Vec<StringEntry>,
    pub string_by_va: FxHashMap<u64, usize>,
    pub analysis_time_ms: u64,
    pub logs: Vec<AnalysisLogEntry>,
}

impl AnalysisResult {
    pub fn function_at(&self, va: u64) -> Option<&FunctionInfo> {
        if let Some(&idx) = self.func_index_by_va.get(&va) {
            return self.functions.get(idx);
        }
        let pos = self.functions.partition_point(|f| f.va <= va);
        if pos > 0 {
            let f = &self.functions[pos - 1];
            if va >= f.va && va < f.end_va {
                return Some(f);
            }
        }
        None
    }
}
