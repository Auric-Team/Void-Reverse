use crate::core::types_db::TypeDb;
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

impl Default for Architecture {
    fn default() -> Self {
        Architecture::X86_64
    }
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

    pub fn pointer_size(&self) -> u32 {
        match self {
            Architecture::AArch64 | Architecture::X86_64 => 8,
            Architecture::Arm32 | Architecture::X86 => 4,
            Architecture::Unknown(_) => 8,
        }
    }

    pub fn is_64bit(&self) -> bool {
        self.pointer_size() == 8
    }

    pub fn default_calling_convention(&self, format: BinaryFormat) -> CallingConvention {
        match (self, format) {
            (Architecture::AArch64, _) => CallingConvention::Aapcs64,
            (Architecture::Arm32, _) => CallingConvention::Aapcs32,
            (Architecture::X86_64, BinaryFormat::Pe64) => CallingConvention::Win64,
            (Architecture::X86_64, _) => CallingConvention::SysVAmd64,
            (Architecture::X86, BinaryFormat::Pe32) => CallingConvention::Stdcall,
            (Architecture::X86, _) => CallingConvention::Cdecl,
            (Architecture::Unknown(_), _) => CallingConvention::Unknown,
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
    Raw,
    Unknown,
}

impl Default for BinaryFormat {
    fn default() -> Self {
        BinaryFormat::Unknown
    }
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
            BinaryFormat::Raw => "Raw Binary",
            BinaryFormat::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CallingConvention {
    Aapcs64,
    Aapcs32,
    SysVAmd64,
    Win64,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    #[default]
    Unknown,
}

impl CallingConvention {
    pub fn display_name(self) -> &'static str {
        match self {
            CallingConvention::Aapcs64 => "AAPCS64",
            CallingConvention::Aapcs32 => "AAPCS32",
            CallingConvention::SysVAmd64 => "SysV AMD64",
            CallingConvention::Win64 => "Win64 x64",
            CallingConvention::Cdecl => "__cdecl",
            CallingConvention::Stdcall => "__stdcall",
            CallingConvention::Fastcall => "__fastcall",
            CallingConvention::Thiscall => "__thiscall",
            CallingConvention::Unknown => "unknown",
        }
    }

    /// Returns the C ABI qualifier keyword appropriate for pseudocode headers.
    /// Never emits `__fastcall` on AArch64 / SysV / ARM32.
    pub fn c_keyword(self) -> &'static str {
        match self {
            CallingConvention::Aapcs64
            | CallingConvention::Aapcs32
            | CallingConvention::SysVAmd64
            | CallingConvention::Unknown => "",
            CallingConvention::Win64 | CallingConvention::Fastcall => "__fastcall",
            CallingConvention::Cdecl => "__cdecl",
            CallingConvention::Stdcall => "__stdcall",
            CallingConvention::Thiscall => "__thiscall",
        }
    }

    pub fn arg_registers(self) -> &'static [&'static str] {
        match self {
            CallingConvention::Aapcs64 => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
            CallingConvention::Aapcs32 => &["r0", "r1", "r2", "r3"],
            CallingConvention::SysVAmd64 => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            CallingConvention::Win64 => &["rcx", "rdx", "r8", "r9"],
            CallingConvention::Fastcall => &["ecx", "edx"],
            CallingConvention::Thiscall => &["ecx"],
            CallingConvention::Cdecl | CallingConvention::Stdcall | CallingConvention::Unknown => {
                &[]
            }
        }
    }

    pub fn return_register(self) -> &'static str {
        match self {
            CallingConvention::Aapcs64 => "x0",
            CallingConvention::Aapcs32 => "r0",
            CallingConvention::SysVAmd64 | CallingConvention::Win64 => "rax",
            CallingConvention::Cdecl
            | CallingConvention::Stdcall
            | CallingConvention::Fastcall
            | CallingConvention::Thiscall => "eax",
            CallingConvention::Unknown => "rax",
        }
    }

    pub fn callee_saved_registers(self) -> &'static [&'static str] {
        match self {
            CallingConvention::Aapcs64 => &[
                "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
            ],
            CallingConvention::Aapcs32 => &["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "lr"],
            CallingConvention::SysVAmd64 => &["rbx", "rbp", "r12", "r13", "r14", "r15"],
            CallingConvention::Win64 => &["rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"],
            CallingConvention::Cdecl
            | CallingConvention::Stdcall
            | CallingConvention::Fastcall
            | CallingConvention::Thiscall => &["ebx", "ebp", "esi", "edi"],
            CallingConvention::Unknown => &[],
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
    #[serde(default)]
    pub forwarder: Option<String>,
    #[serde(default)]
    pub ordinal: Option<u32>,
    #[serde(default)]
    pub is_delayed_import: bool,
}

impl SymbolInfo {
    pub fn display_name(&self, demangle: bool) -> &str {
        if demangle {
            if let Some(ref d) = self.demangled {
                return d.as_str();
            }
        }
        self.name.as_str()
    }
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
    #[serde(default)]
    pub safe_seh: bool,
    #[serde(default)]
    pub authenticode: bool,
    #[serde(default)]
    pub high_entropy_va: bool,
    #[serde(default)]
    pub fortify: bool,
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
            safe_seh: false,
            authenticode: false,
            high_entropy_va: false,
            fortify: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RichHeaderEntry {
    pub comp_id: u32,
    pub prod_id: u16,
    pub build_id: u16,
    pub count: u32,
    pub tool_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelocationInfo {
    pub va: u64,
    pub kind: String,
    pub symbol: Option<String>,
    pub addend: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceInfo {
    pub kind: String,
    pub name: String,
    pub offset: u64,
    pub size: u32,
    pub language: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicTagInfo {
    pub tag: String,
    pub value: u64,
    pub text: Option<String>,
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
    pub tls_callbacks: Vec<u64>,
    pub rich_header: Vec<RichHeaderEntry>,
    pub relocations: Vec<RelocationInfo>,
    pub resources: Vec<ResourceInfo>,
    pub dynamic_tags: Vec<DynamicTagInfo>,
    pub macho_function_starts: Vec<u64>,
    pub delayed_imports: Vec<SymbolInfo>,
    pub version_info: FxHashMap<String, String>,
}

impl Default for BinaryImage {
    fn default() -> Self {
        Self {
            path: String::new(),
            file_name: String::new(),
            file_size: 0,
            format: BinaryFormat::Unknown,
            arch: Architecture::X86_64,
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
            tls_callbacks: Vec::new(),
            rich_header: Vec::new(),
            relocations: Vec::new(),
            resources: Vec::new(),
            dynamic_tags: Vec::new(),
            macho_function_starts: Vec::new(),
            delayed_imports: Vec::new(),
            version_info: FxHashMap::default(),
        }
    }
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
        if self.format == BinaryFormat::Raw {
            let rel = va.checked_sub(self.image_base)?;
            let idx = usize::try_from(rel).ok()?;
            if idx < self.data.len() {
                return Some(idx);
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
        if self.format == BinaryFormat::Raw && offset < self.data.len() {
            return self.image_base.checked_add(off);
        }
        None
    }

    pub fn read_bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        let off = self.va_to_offset(va)?;
        self.data.get(off..off.checked_add(len)?)
    }

    pub fn read_u16_le(&self, va: u64) -> Option<u16> {
        let b = self.read_bytes(va, 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn read_u32_le(&self, va: u64) -> Option<u32> {
        let b = self.read_bytes(va, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_i32_le(&self, va: u64) -> Option<i32> {
        self.read_u32_le(va).map(|v| v as i32)
    }

    pub fn read_u64_le(&self, va: u64) -> Option<u64> {
        let b = self.read_bytes(va, 8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_ptr(&self, va: u64) -> Option<u64> {
        if self.is_64bit {
            let b = self.read_bytes(va, 8)?;
            let arr = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
            Some(if self.little_endian {
                u64::from_le_bytes(arr)
            } else {
                u64::from_be_bytes(arr)
            })
        } else {
            let b = self.read_bytes(va, 4)?;
            let arr = [b[0], b[1], b[2], b[3]];
            Some(u64::from(if self.little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }))
        }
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
        self.sections.iter().find(|s| {
            s.file_size > 0
                && off >= s.file_offset
                && off < s.file_offset.saturating_add(s.file_size)
        })
    }

    pub fn image_va_range(&self) -> (u64, u64) {
        let mut min_va = u64::MAX;
        let mut max_va = 0u64;
        for sec in &self.sections {
            if sec.size > 0 && (sec.readable || sec.executable || sec.writable) {
                min_va = min_va.min(sec.va);
                max_va = max_va.max(sec.va.saturating_add(sec.size));
            }
        }
        if min_va == u64::MAX {
            for seg in &self.segments {
                if seg.mem_size > 0 {
                    min_va = min_va.min(seg.va);
                    max_va = max_va.max(seg.va.saturating_add(seg.mem_size));
                }
            }
        }
        if min_va == u64::MAX {
            (self.image_base, self.image_base.saturating_add(self.file_size))
        } else {
            (min_va, max_va)
        }
    }

    pub fn with_patched_bytes(&self, patches: &[BytePatch]) -> anyhow::Result<Self> {
        let patched = crate::core::project::apply_patches(self, patches)?;
        let mut cloned = self.clone();
        cloned.data = Arc::new(patched);
        Ok(cloned)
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
    pub mem_operand: Option<Box<MemOperand>>,
    pub comment: Option<String>,
    #[serde(default)]
    pub stack_delta: i32,
    #[serde(default)]
    pub regs_read: Vec<String>,
    #[serde(default)]
    pub regs_written: Vec<String>,
    #[serde(default)]
    pub immediate: Option<i64>,
    #[serde(default)]
    pub is_indirect: bool,
    #[serde(default)]
    pub resolved_target_name: Option<String>,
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SwitchTableInfo {
    pub branch_va: u64,
    pub table_va: u64,
    pub index_reg: Option<String>,
    pub entry_size: u8,
    pub targets: Vec<(i64, u64)>,
    pub default_target: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CfgMetadata {
    /// Immediate dominator block id per block (None for entry / unreachable).
    pub dominators: Vec<Option<usize>>,
    /// Block ids that are natural loop headers.
    pub loop_headers: Vec<usize>,
    /// Back-edges (tail_block, header_block).
    pub back_edges: Vec<(usize, usize)>,
    /// Recovered jump/switch tables in this function.
    pub switch_tables: Vec<SwitchTableInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackVar {
    pub name: String,
    pub offset: i64,
    pub size: u32,
    pub type_name: String,
    pub is_arg: bool,
    pub is_saved_reg: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackFrameInfo {
    pub frame_size: u64,
    pub locals_size: u64,
    pub saved_regs: Vec<String>,
    pub arg_count: usize,
    pub vars: Vec<StackVar>,
    pub uses_frame_pointer: bool,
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
    #[serde(default)]
    pub demangled_name: Option<String>,
    #[serde(default)]
    pub calling_convention: CallingConvention,
    #[serde(default)]
    pub prototype: Option<String>,
    #[serde(default)]
    pub stack_frame: StackFrameInfo,
    #[serde(default)]
    pub is_thunk: bool,
    #[serde(default)]
    pub thunk_target: Option<u64>,
    #[serde(default)]
    pub library_match: Option<String>,
}

impl FunctionInfo {
    pub fn display_name(&self, demangle: bool) -> &str {
        if demangle {
            if let Some(ref d) = self.demangled_name {
                return d.as_str();
            }
        }
        self.name.as_str()
    }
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
    Utf8,
    Utf16Le,
    Utf16Be,
}

impl StringEncoding {
    pub fn label(self) -> &'static str {
        match self {
            StringEncoding::Ascii => "ASCII",
            StringEncoding::Utf8 => "UTF-8",
            StringEncoding::Utf16Le => "UTF-16LE",
            StringEncoding::Utf16Be => "UTF-16BE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringEntry {
    pub va: u64,
    pub value: String,
    pub encoding: StringEncoding,
    pub section: String,
    pub xref_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NavBandKind {
    RegularFunc,
    LibraryFunc,
    Thunk,
    StringData,
    ReadOnlyData,
    WritableData,
    Unexplored,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NavBandSegment {
    pub start_va: u64,
    pub end_va: u64,
    pub kind: NavBandKind,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSignatureMatch {
    pub va: u64,
    pub library: String,
    pub matched_name: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedSignature {
    pub va: u64,
    pub pattern: String,
    pub mask: String,
    pub byte_len: usize,
    pub match_count: usize,
    pub is_unique: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchMatchKind {
    Bytes,
    Immediate,
    Text,
    Instruction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub va: u64,
    pub file_offset: usize,
    pub section: String,
    pub function_va: Option<u64>,
    pub kind: SearchMatchKind,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AobMatch {
    pub va: u64,
    pub file_offset: usize,
    pub section: String,
    pub function_va: Option<u64>,
    pub matched_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub anterior_comments: FxHashMap<u64, String>,
    #[serde(default)]
    pub bookmark_notes: FxHashMap<u64, String>,
    #[serde(default)]
    pub func_prototypes: FxHashMap<u64, String>,
    #[serde(default)]
    pub var_renames: FxHashMap<u64, FxHashMap<String, String>>,
    #[serde(default)]
    pub var_types: FxHashMap<u64, FxHashMap<String, String>>,
    #[serde(default)]
    pub types_db: TypeDb,
    #[serde(default)]
    pub undo_patches: Vec<BytePatch>,
    #[serde(default)]
    pub redo_patches: Vec<BytePatch>,
}

impl ProjectAnnotations {
    pub fn push_patch(&mut self, patch: BytePatch) {
        self.redo_patches.clear();
        self.undo_patches.push(patch.clone());
        self.patches.push(patch);
    }

    pub fn undo_last_patch(&mut self) -> Option<BytePatch> {
        let p = self.patches.pop()?;
        let _ = self.undo_patches.pop();
        self.redo_patches.push(p.clone());
        Some(p)
    }

    pub fn redo_last_patch(&mut self) -> Option<BytePatch> {
        let p = self.redo_patches.pop()?;
        self.undo_patches.push(p.clone());
        self.patches.push(p.clone());
        Some(p)
    }

    pub fn set_var_rename(&mut self, func_va: u64, orig: impl Into<String>, new_name: impl Into<String>) {
        self.var_renames
            .entry(func_va)
            .or_default()
            .insert(orig.into(), new_name.into());
    }

    pub fn set_var_type(&mut self, func_va: u64, var_name: impl Into<String>, c_type: impl Into<String>) {
        self.var_types
            .entry(func_va)
            .or_default()
            .insert(var_name.into(), c_type.into());
    }

    pub fn set_func_prototype(&mut self, func_va: u64, proto: impl Into<String>) {
        self.func_prototypes.insert(func_va, proto.into());
    }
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
    pub nav_band: Vec<NavBandSegment>,
    pub cfg_meta: FxHashMap<u64, CfgMetadata>,
    pub switch_tables: FxHashMap<u64, Vec<SwitchTableInfo>>,
    pub symbol_by_va: FxHashMap<u64, String>,
    pub demangled_by_va: FxHashMap<u64, String>,
    pub library_matches: Vec<FunctionSignatureMatch>,
    pub default_types: TypeDb,
}

impl Default for AnalysisResult {
    fn default() -> Self {
        Self {
            image: Arc::new(BinaryImage::default()),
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
            nav_band: Vec::new(),
            cfg_meta: FxHashMap::default(),
            switch_tables: FxHashMap::default(),
            symbol_by_va: FxHashMap::default(),
            demangled_by_va: FxHashMap::default(),
            library_matches: Vec::new(),
            default_types: TypeDb::default(),
        }
    }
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

    pub fn display_name_at(
        &self,
        va: u64,
        annotations: Option<&ProjectAnnotations>,
        demangle: bool,
    ) -> Option<String> {
        if let Some(ann) = annotations {
            if let Some(r) = ann.renames.get(&va) {
                return Some(r.clone());
            }
        }
        if let Some(&idx) = self.func_index_by_va.get(&va) {
            return Some(self.functions[idx].display_name(demangle).to_string());
        }
        if demangle {
            if let Some(d) = self.demangled_by_va.get(&va) {
                return Some(d.clone());
            }
        }
        if let Some(s) = self.symbol_by_va.get(&va) {
            return Some(s.clone());
        }
        None
    }

    pub fn callers_of(&self, func_va: u64) -> &[u64] {
        self.func_index_by_va
            .get(&func_va)
            .and_then(|&idx| self.functions.get(idx))
            .map(|f| f.callers.as_slice())
            .unwrap_or(&[])
    }

    pub fn callees_of(&self, func_va: u64) -> &[u64] {
        self.func_index_by_va
            .get(&func_va)
            .and_then(|&idx| self.functions.get(idx))
            .map(|f| f.callees.as_slice())
            .unwrap_or(&[])
    }
}
