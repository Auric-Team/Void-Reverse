use anyhow::{bail, Result};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructField {
    pub name: String,
    pub type_name: String,
    pub offset: u32,
    pub size: u32,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuncParam {
    pub name: String,
    pub type_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedPrototype {
    pub ret_type: String,
    pub calling_conv: Option<String>,
    pub name: String,
    pub params: Vec<FuncParam>,
    pub variadic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeKind {
    Primitive {
        size: u32,
        signed: bool,
        is_float: bool,
    },
    Pointer {
        target: String,
    },
    Array {
        elem: String,
        count: usize,
    },
    Typedef {
        target: String,
    },
    Struct {
        fields: Vec<StructField>,
        packed: bool,
        size: u32,
        align: u32,
    },
    Union {
        fields: Vec<StructField>,
        size: u32,
        align: u32,
    },
    Enum {
        underlying_size: u32,
        members: Vec<(String, i64)>,
    },
    FunctionProto {
        ret_type: String,
        calling_conv: Option<String>,
        params: Vec<FuncParam>,
        variadic: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeEntry {
    pub name: String,
    pub kind: TypeKind,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub is_builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeDb {
    #[serde(default = "default_ptr_size")]
    pub ptr_size: u32,
    #[serde(default)]
    pub entries: Vec<TypeEntry>,
    #[serde(skip)]
    index: FxHashMap<String, usize>,
}

fn default_ptr_size() -> u32 {
    8
}

impl Default for TypeDb {
    fn default() -> Self {
        Self::with_standard_types(true)
    }
}

impl TypeDb {
    pub fn new(ptr_size: u32) -> Self {
        Self {
            ptr_size: if ptr_size == 4 { 4 } else { 8 },
            entries: Vec::new(),
            index: FxHashMap::default(),
        }
    }

    pub fn rebuild_index(&mut self) {
        self.index.clear();
        for (i, e) in self.entries.iter().enumerate() {
            self.index.insert(e.name.clone(), i);
        }
    }

    pub fn with_standard_types(is_64bit: bool) -> Self {
        Self::with_standard_types_for_target(is_64bit, false)
    }

    /// Populate standard C/Win32/POSIX types. When `is_windows_llp64` is true (PE targets),
    /// `long` / `unsigned long` are 4 bytes per LLP64 instead of `ptr_size` (LP64).
    pub fn with_standard_types_for_target(is_64bit: bool, is_windows_llp64: bool) -> Self {
        let ptr_size = if is_64bit { 8 } else { 4 };
        let long_size = if is_windows_llp64 { 4 } else { ptr_size };
        let mut db = Self::new(ptr_size);

        // C / stdint primitives
        let primitives: &[(&str, u32, bool, bool)] = &[
            ("void", 0, false, false),
            ("bool", 1, false, false),
            ("_Bool", 1, false, false),
            ("char", 1, true, false),
            ("signed char", 1, true, false),
            ("unsigned char", 1, false, false),
            ("short", 2, true, false),
            ("unsigned short", 2, false, false),
            ("int", 4, true, false),
            ("unsigned int", 4, false, false),
            ("long", long_size, true, false),
            ("unsigned long", long_size, false, false),
            ("long long", 8, true, false),
            ("unsigned long long", 8, false, false),
            ("int8_t", 1, true, false),
            ("uint8_t", 1, false, false),
            ("int16_t", 2, true, false),
            ("uint16_t", 2, false, false),
            ("int32_t", 4, true, false),
            ("uint32_t", 4, false, false),
            ("int64_t", 8, true, false),
            ("uint64_t", 8, false, false),
            ("__int8", 1, true, false),
            ("__int16", 2, true, false),
            ("__int32", 4, true, false),
            ("__int64", 8, true, false),
            ("float", 4, true, true),
            ("double", 8, true, true),
            ("size_t", ptr_size, false, false),
            ("ssize_t", ptr_size, true, false),
            ("ptrdiff_t", ptr_size, true, false),
            ("intptr_t", ptr_size, true, false),
            ("uintptr_t", ptr_size, false, false),
            ("wchar_t", 2, false, false),
            ("char16_t", 2, false, false),
            ("char32_t", 4, false, false),
        ];
        for &(name, size, signed, is_float) in primitives {
            db.upsert(TypeEntry {
                name: name.to_string(),
                kind: TypeKind::Primitive {
                    size,
                    signed,
                    is_float,
                },
                comment: None,
                is_builtin: true,
            });
        }

        // Common Win32 / POSIX typedefs
        let typedefs: &[(&str, &str)] = &[
            ("BYTE", "uint8_t"),
            ("WORD", "uint16_t"),
            ("DWORD", "uint32_t"),
            ("QWORD", "uint64_t"),
            ("BOOL", "int32_t"),
            ("BOOLEAN", "uint8_t"),
            ("CHAR", "char"),
            ("WCHAR", "wchar_t"),
            ("UCHAR", "uint8_t"),
            ("USHORT", "uint16_t"),
            ("ULONG", "uint32_t"),
            ("ULONGLONG", "uint64_t"),
            ("LONG", "int32_t"),
            ("LONGLONG", "int64_t"),
            ("NTSTATUS", "int32_t"),
            ("HRESULT", "int32_t"),
            ("PVOID", "void*"),
            ("LPVOID", "void*"),
            ("LPCVOID", "const void*"),
            ("HANDLE", "void*"),
            ("HMODULE", "void*"),
            ("HINSTANCE", "void*"),
            ("HWND", "void*"),
            ("LPCSTR", "const char*"),
            ("LPSTR", "char*"),
            ("LPCWSTR", "const wchar_t*"),
            ("LPWSTR", "wchar_t*"),
            ("SIZE_T", "size_t"),
            ("ULONG_PTR", "uintptr_t"),
            ("DWORD_PTR", "uintptr_t"),
            ("pid_t", "int32_t"),
            ("uid_t", "uint32_t"),
            ("gid_t", "uint32_t"),
            ("off_t", "int64_t"),
            ("time_t", "int64_t"),
            ("pthread_t", "uintptr_t"),
        ];
        for &(name, target) in typedefs {
            db.upsert(TypeEntry {
                name: name.to_string(),
                kind: TypeKind::Typedef {
                    target: target.to_string(),
                },
                comment: None,
                is_builtin: true,
            });
        }

        // Standard Win32 & POSIX structs
        let builtin_structs = [
            "struct GUID { uint32_t Data1; uint16_t Data2; uint16_t Data3; uint8_t Data4[8]; };",
            "struct RECT { int32_t left; int32_t top; int32_t right; int32_t bottom; };",
            "struct POINT { int32_t x; int32_t y; };",
            "struct LIST_ENTRY { void* Flink; void* Blink; };",
            "struct UNICODE_STRING { uint16_t Length; uint16_t MaximumLength; wchar_t* Buffer; };",
            "struct ANSI_STRING { uint16_t Length; uint16_t MaximumLength; char* Buffer; };",
            "struct SYSTEMTIME { uint16_t wYear; uint16_t wMonth; uint16_t wDayOfWeek; uint16_t wDay; uint16_t wHour; uint16_t wMinute; uint16_t wSecond; uint16_t wMilliseconds; };",
            "struct IMAGE_DOS_HEADER { uint16_t e_magic; uint16_t e_cblp; uint16_t e_cp; uint16_t e_crlc; uint16_t e_cparhdr; uint16_t e_minalloc; uint16_t e_maxalloc; uint16_t e_ss; uint16_t e_sp; uint16_t e_csum; uint16_t e_ip; uint16_t e_cs; uint16_t e_lfarlc; uint16_t e_ovno; uint16_t e_res[4]; uint16_t e_oemid; uint16_t e_oeminfo; uint16_t e_res2[10]; int32_t e_lfanew; };",
            "struct IMAGE_FILE_HEADER { uint16_t Machine; uint16_t NumberOfSections; uint32_t TimeDateStamp; uint32_t PointerToSymbolTable; uint32_t NumberOfSymbols; uint16_t SizeOfOptionalHeader; uint16_t Characteristics; };",
            "struct IMAGE_SECTION_HEADER { char Name[8]; uint32_t VirtualSize; uint32_t VirtualAddress; uint32_t SizeOfRawData; uint32_t PointerToRawData; uint32_t PointerToRelocations; uint32_t PointerToLinenumbers; uint16_t NumberOfRelocations; uint16_t NumberOfLinenumbers; uint32_t Characteristics; };",
            "struct timespec { int64_t tv_sec; int64_t tv_nsec; };",
            "struct timeval { int64_t tv_sec; int64_t tv_usec; };",
            "struct iovec { void* iov_base; size_t iov_len; };",
            "struct sockaddr { uint16_t sa_family; char sa_data[14]; };",
            "struct sockaddr_in { uint16_t sin_family; uint16_t sin_port; uint32_t sin_addr; uint8_t sin_zero[8]; };",
        ];
        for src in builtin_structs {
            if let Ok(added) = db.parse_and_add_c_decl(src) {
                for name in added {
                    if let Some(entry) = db.get_mut(&name) {
                        entry.is_builtin = true;
                    }
                }
            }
        }

        db
    }

    pub fn upsert(&mut self, entry: TypeEntry) {
        if self.index.len() != self.entries.len() {
            self.rebuild_index();
        }
        if let Some(&idx) = self.index.get(&entry.name) {
            self.entries[idx] = entry;
        } else {
            let idx = self.entries.len();
            self.index.insert(entry.name.clone(), idx);
            self.entries.push(entry);
        }
    }

    pub fn remove(&mut self, name: &str) -> bool {
        if self.index.len() != self.entries.len() {
            self.rebuild_index();
        }
        if let Some(&idx) = self.index.get(name) {
            self.entries.remove(idx);
            self.rebuild_index();
            true
        } else {
            false
        }
    }

    pub fn get(&self, name: &str) -> Option<&TypeEntry> {
        let clean = strip_type_qualifiers(name);
        if let Some(&idx) = self.index.get(clean) {
            return self.entries.get(idx);
        }
        self.entries.iter().find(|e| e.name == clean)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut TypeEntry> {
        let clean = strip_type_qualifiers(name).to_string();
        if self.index.len() != self.entries.len() {
            self.rebuild_index();
        }
        if let Some(&idx) = self.index.get(&clean) {
            return self.entries.get_mut(idx);
        }
        self.entries.iter_mut().find(|e| e.name == clean)
    }

    pub fn all_entries(&self) -> &[TypeEntry] {
        &self.entries
    }

    pub fn user_entries(&self) -> impl Iterator<Item = &TypeEntry> {
        self.entries.iter().filter(|e| !e.is_builtin)
    }

    pub fn merge_from(&mut self, other: &TypeDb) {
        for e in &other.entries {
            if !e.is_builtin || self.get(&e.name).is_none() {
                self.upsert(e.clone());
            }
        }
    }

    pub fn size_of(&self, type_name: &str) -> Option<u32> {
        let mut visited = FxHashSet::default();
        self.size_align_inner(type_name, &mut visited).map(|(s, _)| s)
    }

    pub fn align_of(&self, type_name: &str) -> Option<u32> {
        let mut visited = FxHashSet::default();
        self.size_align_inner(type_name, &mut visited).map(|(_, a)| a)
    }

    fn size_align_inner(
        &self,
        raw: &str,
        visited: &mut FxHashSet<String>,
    ) -> Option<(u32, u32)> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        // Array syntax: T[N]
        if let Some(bracket) = s.rfind('[') {
            if s.ends_with(']') {
                let elem = s[..bracket].trim();
                let count_str = s[bracket + 1..s.len() - 1].trim();
                if let Ok(count) = parse_int_literal(count_str) {
                    let (es, ea) = self.size_align_inner(elem, visited)?;
                    let cnt = if count <= 0 {
                        0u32
                    } else {
                        u32::try_from(count).unwrap_or(u32::MAX)
                    };
                    return Some((es.saturating_mul(cnt), ea));
                }
            }
        }
        // Pointer syntax: T*
        if s.ends_with('*') {
            return Some((self.ptr_size, self.ptr_size));
        }

        let clean = strip_type_qualifiers(s);
        if !visited.insert(clean.to_string()) {
            return Some((self.ptr_size, self.ptr_size));
        }

        let res = if let Some(entry) = self.get(clean) {
            match &entry.kind {
                TypeKind::Primitive { size, .. } => Some((*size, (*size).max(1))),
                TypeKind::Pointer { .. } => Some((self.ptr_size, self.ptr_size)),
                TypeKind::Array { elem, count } => {
                    let (es, ea) = self.size_align_inner(elem, visited)?;
                    let cnt = u32::try_from(*count).unwrap_or(u32::MAX);
                    Some((es.saturating_mul(cnt), ea))
                }
                TypeKind::Typedef { target } => self.size_align_inner(target, visited),
                TypeKind::Struct { size, align, .. } | TypeKind::Union { size, align, .. } => {
                    Some((*size, (*align).max(1)))
                }
                TypeKind::Enum {
                    underlying_size, ..
                } => Some((*underlying_size, (*underlying_size).max(1))),
                TypeKind::FunctionProto { .. } => Some((self.ptr_size, self.ptr_size)),
            }
        } else {
            None
        };
        visited.remove(clean);
        res
    }

    pub fn field_at_offset(&self, struct_name: &str, offset: u32) -> Option<&StructField> {
        let mut visited = FxHashSet::default();
        self.field_at_offset_inner(struct_name, offset, &mut visited)
    }

    fn field_at_offset_inner(
        &self,
        struct_name: &str,
        offset: u32,
        visited: &mut FxHashSet<String>,
    ) -> Option<&StructField> {
        let clean = strip_type_qualifiers(struct_name)
            .trim_end_matches('*')
            .trim();
        if !visited.insert(clean.to_string()) {
            return None;
        }
        let entry = self.get(clean)?;
        match &entry.kind {
            TypeKind::Typedef { target } => self.field_at_offset_inner(target, offset, visited),
            TypeKind::Struct { fields, .. } | TypeKind::Union { fields, .. } => fields
                .iter()
                .find(|f| offset >= f.offset && offset < f.offset.saturating_add(f.size.max(1))),
            _ => None,
        }
    }

    pub fn resolve_field_path(&self, struct_name: &str, offset: u32) -> Option<(String, String)> {
        self.resolve_field_path_depth(struct_name, offset, 0)
    }

    fn resolve_field_path_depth(
        &self,
        struct_name: &str,
        offset: u32,
        depth: usize,
    ) -> Option<(String, String)> {
        if depth > 6 {
            return None;
        }
        let field = self.field_at_offset(struct_name, offset)?;
        let inner_off = offset.saturating_sub(field.offset);
        if inner_off == 0 {
            return Some((field.name.clone(), field.type_name.clone()));
        }
        if let Some((sub_path, sub_ty)) =
            self.resolve_field_path_depth(&field.type_name, inner_off, depth + 1)
        {
            return Some((format!("{}.{}", field.name, sub_path), sub_ty));
        }
        Some((
            format!("{}+0x{:x}", field.name, inner_off),
            field.type_name.clone(),
        ))
    }

    pub fn define_struct(
        &mut self,
        name: &str,
        raw_fields: &[(String, String, Option<String>)],
        packed: bool,
        comment: Option<String>,
    ) -> TypeEntry {
        let mut fields = Vec::with_capacity(raw_fields.len());
        let mut cur_offset = 0u32;
        let mut max_align = 1u32;

        for (fname, ftype, fcomment) in raw_fields {
            let fsize = self.size_of(ftype).unwrap_or(self.ptr_size).max(1);
            let falign = if packed {
                1
            } else {
                self.align_of(ftype).unwrap_or(self.ptr_size).clamp(1, 16)
            };
            max_align = max_align.max(falign);
            cur_offset = align_up(cur_offset, falign);
            fields.push(StructField {
                name: fname.clone(),
                type_name: ftype.clone(),
                offset: cur_offset,
                size: fsize,
                comment: fcomment.clone(),
            });
            cur_offset = cur_offset.saturating_add(fsize);
        }

        let total_size = if packed {
            cur_offset
        } else {
            align_up(cur_offset, max_align)
        };

        let entry = TypeEntry {
            name: name.to_string(),
            kind: TypeKind::Struct {
                fields,
                packed,
                size: total_size,
                align: max_align,
            },
            comment,
            is_builtin: false,
        };
        self.upsert(entry.clone());
        entry
    }

    pub fn define_union(
        &mut self,
        name: &str,
        raw_fields: &[(String, String, Option<String>)],
        comment: Option<String>,
    ) -> TypeEntry {
        let mut fields = Vec::with_capacity(raw_fields.len());
        let mut max_size = 0u32;
        let mut max_align = 1u32;
        for (fname, ftype, fcomment) in raw_fields {
            let fsize = self.size_of(ftype).unwrap_or(self.ptr_size).max(1);
            let falign = self.align_of(ftype).unwrap_or(self.ptr_size).clamp(1, 16);
            max_size = max_size.max(fsize);
            max_align = max_align.max(falign);
            fields.push(StructField {
                name: fname.clone(),
                type_name: ftype.clone(),
                offset: 0,
                size: fsize,
                comment: fcomment.clone(),
            });
        }
        let total_size = align_up(max_size, max_align);
        let entry = TypeEntry {
            name: name.to_string(),
            kind: TypeKind::Union {
                fields,
                size: total_size,
                align: max_align,
            },
            comment,
            is_builtin: false,
        };
        self.upsert(entry.clone());
        entry
    }

    /// Parses one or more C struct / union / enum / typedef / prototype declarations and inserts them.
    pub fn parse_and_add_c_decl(&mut self, input: &str) -> Result<Vec<String>> {
        let cleaned = strip_c_comments(input);
        let statements = split_top_level_decls(&cleaned);
        if statements.is_empty() {
            bail!("empty C declaration");
        }
        let mut added = Vec::new();
        for stmt in statements {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if let Some(names) = self.parse_single_decl(s)? {
                added.extend(names);
            }
        }
        if added.is_empty() {
            bail!("no valid C type or prototype recognized");
        }
        Ok(added)
    }

    fn parse_single_decl(&mut self, s: &str) -> Result<Option<Vec<String>>> {
        let packed = s.contains("__attribute__((packed))")
            || s.contains("__packed")
            || s.contains("#pragma pack(1)");
        let s = s
            .replace("__attribute__((packed))", "")
            .replace("__packed", "")
            .trim()
            .to_string();

        // Struct / Union (with optional leading `typedef`, any ASCII/Unicode whitespace)
        let (is_typedef, body_src) = match strip_kw_ws(&s, "typedef") {
            Some(rest) => (true, rest),
            None => (false, s.as_str()),
        };

        if let Some((is_union, after_kw)) = strip_kw_ws_or_brace(body_src, "struct")
            .map(|rest| (false, rest))
            .or_else(|| strip_kw_ws_or_brace(body_src, "union").map(|rest| (true, rest)))
            .filter(|(_, rest)| rest.contains('{'))
        {
            let open = after_kw
                .find('{')
                .ok_or_else(|| anyhow::anyhow!("missing '{{' in struct/union"))?;
            let close = after_kw
                .rfind('}')
                .ok_or_else(|| anyhow::anyhow!("missing '}}' in struct/union"))?;
            if close < open {
                bail!("malformed braces in struct/union declaration");
            }
            let tag_name = after_kw[..open].trim();
            let body = &after_kw[open + 1..close];
            let tail = after_kw[close + 1..].trim().trim_end_matches(';').trim();

            let primary_name = if !tail.is_empty() {
                tail.split(',').next().unwrap_or(tail).trim().to_string()
            } else if !tag_name.is_empty() {
                tag_name.to_string()
            } else {
                bail!("anonymous struct/union requires a name");
            };

            let mut parsed_fields = Vec::new();
            for field_stmt in body.split(';') {
                let fs = field_stmt.trim();
                if fs.is_empty() {
                    continue;
                }
                let (ftype, fname) = parse_c_field_decl(fs)?;
                parsed_fields.push((fname, ftype, None));
            }

            if is_union {
                self.define_union(&primary_name, &parsed_fields, None);
            } else {
                self.define_struct(&primary_name, &parsed_fields, packed, None);
            }
            let mut out = vec![primary_name.clone()];
            if !tag_name.is_empty() && tag_name != primary_name {
                self.upsert(TypeEntry {
                    name: tag_name.to_string(),
                    kind: TypeKind::Typedef {
                        target: primary_name,
                    },
                    comment: None,
                    is_builtin: false,
                });
                out.push(tag_name.to_string());
            }
            return Ok(Some(out));
        }

        // Enum
        if let Some(after_kw) = strip_kw_ws_or_brace(body_src, "enum").filter(|r| r.contains('{')) {
            let open = after_kw
                .find('{')
                .ok_or_else(|| anyhow::anyhow!("missing '{{' in enum"))?;
            let close = after_kw
                .rfind('}')
                .ok_or_else(|| anyhow::anyhow!("missing '}}' in enum"))?;
            if close < open {
                bail!("malformed braces in enum declaration");
            }
            let tag_name = after_kw[..open].trim();
            let body = &after_kw[open + 1..close];
            let tail = after_kw[close + 1..].trim().trim_end_matches(';').trim();
            let primary_name = if !tail.is_empty() {
                tail.to_string()
            } else if !tag_name.is_empty() {
                tag_name.to_string()
            } else {
                bail!("anonymous enum requires a name");
            };

            let mut members = Vec::new();
            let mut next_val = 0i64;
            for item in body.split(',') {
                let it = item.trim();
                if it.is_empty() {
                    continue;
                }
                if let Some((k, v)) = it.split_once('=') {
                    let val = parse_int_literal(v.trim())?;
                    members.push((k.trim().to_string(), val));
                    next_val = val.wrapping_add(1);
                } else {
                    members.push((it.to_string(), next_val));
                    next_val = next_val.wrapping_add(1);
                }
            }
            self.upsert(TypeEntry {
                name: primary_name.clone(),
                kind: TypeKind::Enum {
                    underlying_size: 4,
                    members,
                },
                comment: None,
                is_builtin: false,
            });
            return Ok(Some(vec![primary_name]));
        }

        // Simple typedef: `typedef unsigned long QWORD;`
        if is_typedef {
            let trimmed = body_src.trim_end_matches(';').trim();
            let (target, alias) = parse_c_field_decl(trimmed)?;
            self.upsert(TypeEntry {
                name: alias.clone(),
                kind: TypeKind::Typedef { target },
                comment: None,
                is_builtin: false,
            });
            return Ok(Some(vec![alias]));
        }

        // Function prototype: `int __fastcall foo(void *ctx, size_t len);`
        if s.contains('(') && s.contains(')') {
            let proto = parse_function_prototype(&s)?;
            self.upsert(TypeEntry {
                name: proto.name.clone(),
                kind: TypeKind::FunctionProto {
                    ret_type: proto.ret_type,
                    calling_conv: proto.calling_conv,
                    params: proto.params,
                    variadic: proto.variadic,
                },
                comment: None,
                is_builtin: false,
            });
            return Ok(Some(vec![proto.name]));
        }

        bail!("unrecognized C declaration: {s}");
    }

    pub fn format_c_decl(&self, name: &str) -> Option<String> {
        let entry = self.get(name)?;
        let out = match &entry.kind {
            TypeKind::Primitive { size, .. } => {
                format!("/* builtin primitive: {} ({} bytes) */", entry.name, size)
            }
            TypeKind::Pointer { target } => format!("typedef {}* {};", target, entry.name),
            TypeKind::Array { elem, count } => {
                format!("typedef {} {}[{}];", elem, entry.name, count)
            }
            TypeKind::Typedef { target } => {
                format!("typedef {};", format_c_typed_ident(target, &entry.name))
            }
            TypeKind::Struct {
                fields,
                packed,
                size,
                align,
            } => {
                let mut s = format!(
                    "/* size: 0x{:X} ({} bytes), align: {} {}*/\nstruct {} {{\n",
                    size,
                    size,
                    align,
                    if *packed { "packed " } else { "" },
                    entry.name
                );
                for f in fields {
                    s.push_str(&format!(
                        "    {}; // +0x{:02X} ({}B)\n",
                        format_c_typed_ident(&f.type_name, &f.name),
                        f.offset,
                        f.size
                    ));
                }
                s.push_str("};");
                s
            }
            TypeKind::Union { fields, size, .. } => {
                let mut s = format!("/* size: 0x{:X} ({} bytes) */\nunion {} {{\n", size, size, entry.name);
                for f in fields {
                    s.push_str(&format!(
                        "    {}; // +0x00 ({}B)\n",
                        format_c_typed_ident(&f.type_name, &f.name),
                        f.size
                    ));
                }
                s.push_str("};");
                s
            }
            TypeKind::Enum { members, .. } => {
                let mut s = format!("enum {} {{\n", entry.name);
                for (m, v) in members {
                    s.push_str(&format!("    {} = 0x{:X},\n", m, v));
                }
                s.push_str("};");
                s
            }
            TypeKind::FunctionProto {
                ret_type,
                calling_conv,
                params,
                variadic,
            } => {
                let cc = calling_conv
                    .as_deref()
                    .filter(|c| !c.is_empty())
                    .map(|c| format!("{c} "))
                    .unwrap_or_default();
                let mut pstr: Vec<String> = params
                    .iter()
                    .map(|p| format_c_typed_ident(&p.type_name, &p.name))
                    .collect();
                if *variadic {
                    pstr.push("...".to_string());
                }
                if pstr.is_empty() {
                    pstr.push("void".to_string());
                }
                format!("{} {}{}({});", ret_type, cc, entry.name, pstr.join(", "))
            }
        };
        Some(out)
    }

    pub fn export_c_header(&self) -> String {
        let mut out = String::from("/* Void-Reverse Local Types Header */\n#pragma once\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n\n");
        for e in &self.entries {
            if e.is_builtin {
                continue;
            }
            if let Some(decl) = self.format_c_decl(&e.name) {
                out.push_str(&decl);
                out.push_str("\n\n");
            }
        }
        out
    }
}

pub fn parse_function_prototype(input: &str) -> Result<ParsedPrototype> {
    let clean = strip_c_comments(input).trim().trim_end_matches(';').trim().to_string();
    let open = clean
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("missing '(' in prototype"))?;
    let close = clean
        .rfind(')')
        .ok_or_else(|| anyhow::anyhow!("missing ')' in prototype"))?;
    if close < open {
        bail!("malformed parameter list");
    }
    let header = clean[..open].trim();
    let params_str = clean[open + 1..close].trim();

    // Extract calling convention if present
    let ccs = [
        "__fastcall",
        "__stdcall",
        "__cdecl",
        "__thiscall",
        "__vectorcall",
        "__usercall",
    ];
    let mut calling_conv = None;
    let mut header_no_cc = header.to_string();
    for cc in ccs {
        if header_no_cc.contains(cc) {
            calling_conv = Some(cc.to_string());
            header_no_cc = header_no_cc.replace(cc, " ");
            break;
        }
    }

    let (ret_type, name) = parse_c_field_decl(header_no_cc.trim())?;
    let mut params = Vec::new();
    let mut variadic = false;

    if !params_str.is_empty() && params_str != "void" {
        for (idx, part) in split_params_paren_aware(params_str).into_iter().enumerate() {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if p == "..." {
                variadic = true;
                continue;
            }
            match parse_c_field_decl(p) {
                Ok((ty, pname)) => params.push(FuncParam {
                    name: pname,
                    type_name: ty,
                }),
                Err(_) => params.push(FuncParam {
                    name: format!("a{}", idx + 1),
                    type_name: p.to_string(),
                }),
            }
        }
    }

    Ok(ParsedPrototype {
        ret_type,
        calling_conv,
        name,
        params,
        variadic,
    })
}

fn format_c_typed_ident(ty: &str, name: &str) -> String {
    let t = ty.trim();
    if let Some(lb) = t.find('[') {
        if t.ends_with(']') {
            let base = t[..lb].trim_end();
            let suffix = &t[lb..];
            return format!("{base} {name}{suffix}");
        }
    }
    format!("{t} {name}")
}

fn strip_kw_ws<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let first = rest.chars().next()?;
    if first.is_whitespace() {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn strip_kw_ws_or_brace<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let first = rest.chars().next()?;
    if first.is_whitespace() || first == '{' {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn split_params_paren_aware(params: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut start = 0usize;
    for (idx, ch) in params.char_indices() {
        match ch {
            '(' => paren = paren.saturating_add(1),
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket = bracket.saturating_add(1),
            ']' => bracket = bracket.saturating_sub(1),
            ',' if paren == 0 && bracket == 0 => {
                parts.push(&params[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&params[start..]);
    parts
}

fn align_up(v: u32, align: u32) -> u32 {
    if align <= 1 {
        return v;
    }
    if align.is_power_of_two() {
        let mask = align - 1;
        v.checked_add(mask).map_or(u32::MAX & !mask, |x| x & !mask)
    } else {
        let rem = v % align;
        if rem == 0 {
            v
        } else {
            v.saturating_add(align - rem)
        }
    }
}

fn strip_type_qualifiers(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = strip_kw_ws(s, "const")
            .or_else(|| strip_kw_ws(s, "volatile"))
            .or_else(|| strip_kw_ws(s, "struct"))
            .or_else(|| strip_kw_ws(s, "union"))
            .or_else(|| strip_kw_ws(s, "enum"))
        {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_int_literal(s: &str) -> Result<i64> {
    let t = s.trim();
    if let Some(neg) = t.strip_prefix('-') {
        let nt = neg.trim();
        let mag = if let Some(hex) = nt.strip_prefix("0x").or_else(|| nt.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)?
        } else {
            nt.parse::<u64>()?
        };
        if mag == (i64::MAX as u64) + 1 {
            return Ok(i64::MIN);
        }
        let signed = i64::try_from(mag)?;
        return signed
            .checked_neg()
            .ok_or_else(|| anyhow::anyhow!("integer literal overflow: {t}"));
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Ok(i64::from_str_radix(hex, 16)?)
    } else {
        Ok(t.parse::<i64>()?)
    }
}

fn parse_c_field_decl(decl: &str) -> Result<(String, String)> {
    let s = decl.trim();
    if s.is_empty() {
        bail!("empty field declaration");
    }
    // Check trailing array dimension: `uint8_t buf[16]`
    let (base_decl, array_suffix) = if let Some(lb) = s.rfind('[') {
        if s.ends_with(']') {
            (s[..lb].trim(), Some(&s[lb..]))
        } else {
            (s, None)
        }
    } else {
        (s, None)
    };

    // Split off trailing identifier (alphanumeric + '_')
    let bytes = base_decl.as_bytes();
    let mut id_start = bytes.len();
    while id_start > 0 {
        let c = bytes[id_start - 1];
        if c.is_ascii_alphanumeric() || c == b'_' {
            id_start -= 1;
        } else {
            break;
        }
    }
    if id_start == bytes.len() || id_start == 0 {
        bail!("could not split type and name in '{decl}'");
    }
    let name = base_decl[id_start..].trim().to_string();
    let mut ty = base_decl[..id_start].trim().to_string();
    // Normalize pointer spacing: `void *` -> `void*`
    while ty.contains(" *") {
        ty = ty.replace(" *", "*");
    }
    if let Some(arr) = array_suffix {
        ty.push_str(arr);
    }
    if ty.is_empty() || name.is_empty() {
        bail!("malformed declaration '{decl}'");
    }
    Ok((ty, name))
}

fn strip_c_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn split_top_level_decls(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in src.chars() {
        match ch {
            '{' => {
                depth += 1;
                cur.push(ch);
            }
            '}' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ';' if depth == 0 => {
                cur.push(';');
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let rem = cur.trim().to_string();
    if !rem.is_empty() {
        out.push(rem);
    }
    out
}
