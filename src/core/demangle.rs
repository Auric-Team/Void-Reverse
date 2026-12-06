//! Pure-Rust multi-ABI symbol demangler supporting:
//! - Itanium C++ ABI (`_Z...`, `__Z...`)
//! - Rust legacy (`_ZN...17h<hex>E`) and Rust v0 (`_R...`)
//! - MSVC C++ decorated names (`?...`)

pub fn demangle_symbol(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Strip ELF symbol version suffix like `foo@@GLIBC_2.17`, but NEVER strip `@` on MSVC names (`?...`)
    let base = if s.starts_with('?') {
        s
    } else {
        s.split('@').next().unwrap_or(s)
    };
    if base.starts_with("_RN") || base.starts_with("_RM") || base.starts_with("_RC") || base.starts_with("_RY") {
        if let Some(d) = demangle_rust_v0(base) {
            return Some(d);
        }
    }
    if base.starts_with("_ZN") || base.starts_with("__ZN") {
        if looks_like_rust_legacy(base) {
            if let Some(d) = demangle_rust_legacy(base) {
                return Some(d);
            }
        }
    }
    if let Some(rest) = base.strip_prefix("_Z").or_else(|| base.strip_prefix("__Z")) {
        if let Some(d) = demangle_itanium(rest) {
            return Some(d);
        }
    }
    if base.starts_with('?') {
        if let Some(d) = demangle_msvc(base) {
            return Some(d);
        }
    }
    None
}

pub fn short_demangled_name(raw: &str) -> String {
    if let Some(full) = demangle_symbol(raw) {
        if let Some(idx) = full.find('(') {
            return full[..idx].trim().to_string();
        }
        return full;
    }
    raw.to_string()
}

fn looks_like_rust_legacy(s: &str) -> bool {
    // Rust legacy symbols typically end with `17h<16 lowercase hex>E`
    let b = s.as_bytes();
    if b.len() < 22 || !b.ends_with(b"E") {
        return false;
    }
    let tail = &b[b.len() - 20..b.len() - 1];
    tail.starts_with(b"17h") && tail[3..].iter().all(|c| c.is_ascii_hexdigit())
}

fn unescape_rust_legacy_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    let mut i = 0;
    let b = seg.as_bytes();
    while i < b.len() {
        if b[i] == b'$' {
            if let Some(after) = seg.get(i + 1..) {
                if let Some(end_rel) = after.find('$') {
                    let code = &after[..end_rel];
                    let rep = match code {
                        "SP" => Some("@"),
                        "BP" => Some("*"),
                        "RF" => Some("&"),
                        "LT" => Some("<"),
                        "GT" => Some(">"),
                        "LP" => Some("("),
                        "RP" => Some(")"),
                        "C" => Some(","),
                        _ if code.starts_with('u') => {
                            if let Ok(cp) = u32::from_str_radix(&code[1..], 16) {
                                if let Some(ch) = char::from_u32(cp) {
                                    out.push(ch);
                                    i += end_rel + 2;
                                    continue;
                                }
                            }
                            None
                        }
                        _ => None,
                    };
                    if let Some(r) = rep {
                        out.push_str(r);
                        i += end_rel + 2;
                        continue;
                    }
                }
            }
        }
        if i + 1 < b.len() && b[i] == b'.' && b[i + 1] == b'.' {
            out.push_str("::");
            i += 2;
        } else if let Some(ch) = seg.get(i..).and_then(|r| r.chars().next()) {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn demangle_rust_legacy(s: &str) -> Option<String> {
    let mut rest = s.strip_prefix("_ZN").or_else(|| s.strip_prefix("__ZN"))?;
    let mut parts = Vec::new();
    while !rest.is_empty() && !rest.starts_with('E') {
        let digit_end = rest
            .bytes()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if digit_end == 0 {
            return None;
        }
        let len: usize = rest.get(..digit_end)?.parse().ok()?;
        rest = rest.get(digit_end..)?;
        let seg = rest.get(..len)?;
        rest = rest.get(len..)?;
        if seg.len() == 17 && seg.starts_with('h') && seg[1..].bytes().all(|c| c.is_ascii_hexdigit())
        {
            continue;
        }
        let cleaned = seg.strip_prefix('_').unwrap_or(seg);
        parts.push(unescape_rust_legacy_segment(cleaned));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("::"))
    }
}

fn demangle_rust_v0(s: &str) -> Option<String> {
    if !s.is_ascii() {
        return None;
    }
    // Practical Rust v0 path extractor for crate/module/function identifiers
    let mut rest = s.strip_prefix("_R")?;
    let mut parts = Vec::new();
    let mut safety = 0;
    while !rest.is_empty() && safety < 64 {
        safety += 1;
        let first = rest.as_bytes()[0] as char;
        match first {
            'N' => {
                // Namespace tag: N <ns-char> <path> <ident>
                rest = rest.get(2..)?;
            }
            'C' | 'M' | 'X' | 'Y' | 'I' | 'v' | 't' | 'c' | 's' | 'k' => {
                rest = rest.get(1..)?;
            }
            '0'..='9' => {
                let dlen = rest.bytes().take_while(|c| c.is_ascii_digit()).count();
                let len: usize = rest.get(..dlen)?.parse().ok()?;
                rest = rest.get(dlen..)?;
                if let Some(after_u) = rest.strip_prefix('_') {
                    rest = after_u;
                }
                let Some(ident) = rest.get(..len) else {
                    break;
                };
                rest = rest.get(len..).unwrap_or("");
                if !ident.is_empty() && ident.bytes().all(|b| b.is_ascii_graphic()) {
                    parts.push(ident.to_string());
                }
            }
            'u' => {
                // Punycode ident: u<len>_<bytes>
                rest = rest.get(1..)?;
                let dlen = rest.bytes().take_while(|c| c.is_ascii_digit()).count();
                if dlen == 0 {
                    break;
                }
                let len: usize = rest.get(..dlen)?.parse().ok()?;
                rest = rest.get(dlen..)?;
                if let Some(after_u) = rest.strip_prefix('_') {
                    rest = after_u;
                }
                let Some(ident) = rest.get(..len) else {
                    break;
                };
                rest = rest.get(len..).unwrap_or("");
                parts.push(ident.to_string());
            }
            'E' => {
                rest = rest.get(1..)?;
            }
            _ => {
                // Skip disambiguator / base-62 backref
                rest = rest.get(1..)?;
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("::"))
    }
}

struct ItaniumParser<'a> {
    src: &'a str,
    pos: usize,
    subs: Vec<String>,
    last_name: String,
}

impl<'a> ItaniumParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            subs: Vec::new(),
            last_name: String::new(),
        }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    fn parse_number(&mut self) -> Option<usize> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        self.src[start..self.pos].parse::<usize>().ok()
    }

    fn parse_source_name(&mut self) -> Option<String> {
        let len = self.parse_number()?;
        let end = self.pos.checked_add(len)?;
        let name = self.src.get(self.pos..end)?.to_string();
        self.pos = end;
        self.last_name = name.clone();
        Some(name)
    }

    fn parse_operator(&mut self) -> Option<String> {
        let r = self.rest();
        let two = r.get(..2)?;
        let op = match two {
            "nw" => "operator new",
            "na" => "operator new[]",
            "dl" => "operator delete",
            "da" => "operator delete[]",
            "ps" => "operator+",
            "ng" => "operator-",
            "ad" => "operator&",
            "de" => "operator*",
            "co" => "operator~",
            "pl" => "operator+",
            "mi" => "operator-",
            "ml" => "operator*",
            "dv" => "operator/",
            "rm" => "operator%",
            "an" => "operator&",
            "or" => "operator|",
            "eo" => "operator^",
            "aS" => "operator=",
            "pL" => "operator+=",
            "mI" => "operator-=",
            "mL" => "operator*=",
            "dV" => "operator/=",
            "rM" => "operator%=",
            "aN" => "operator&=",
            "oR" => "operator|=",
            "eO" => "operator^=",
            "ls" => "operator<<",
            "rs" => "operator>>",
            "lS" => "operator<<=",
            "rS" => "operator>>=",
            "eq" => "operator==",
            "ne" => "operator!=",
            "lt" => "operator<",
            "gt" => "operator>",
            "le" => "operator<=",
            "ge" => "operator>=",
            "nt" => "operator!",
            "aa" => "operator&&",
            "oo" => "operator||",
            "pp" => "operator++",
            "mm" => "operator--",
            "cm" => "operator,",
            "pm" => "operator->*",
            "pt" => "operator->",
            "cl" => "operator()",
            "ix" => "operator[]",
            "qu" => "operator?",
            _ => return None,
        };
        self.pos += 2;
        Some(op.to_string())
    }

    fn parse_substitution(&mut self) -> Option<String> {
        if !self.starts_with("S") {
            return None;
        }
        self.pos += 1;
        let next = self.peek()?;
        let std_sub = match next {
            b't' => Some("std"),
            b'a' => Some("std::allocator"),
            b'b' => Some("std::basic_string"),
            b's' => Some("std::string"),
            b'i' => Some("std::istream"),
            b'o' => Some("std::ostream"),
            b'd' => Some("std::iostream"),
            _ => None,
        };
        if let Some(s) = std_sub {
            self.pos += 1;
            return Some(s.to_string());
        }
        if next == b'_' {
            self.pos += 1;
            return self.subs.first().cloned().or_else(|| Some("S_".to_string()));
        }
        // Base-36 seq-id followed by '_'
        let start = self.pos;
        while self.peek().is_some_and(|c| c != b'_') {
            self.pos += 1;
        }
        if self.peek() != Some(b'_') {
            return None;
        }
        let seq = self.src.get(start..self.pos)?;
        self.pos += 1;
        let idx = usize::from_str_radix(seq, 36).ok()?.checked_add(1)?;
        self.subs
            .get(idx)
            .cloned()
            .or_else(|| Some(format!("S{seq}_")))
    }

    fn parse_template_args(&mut self, depth: usize) -> Option<String> {
        if depth > 12 || self.peek() != Some(b'I') {
            return None;
        }
        self.pos += 1;
        let mut args = Vec::new();
        while self.peek().is_some() && self.peek() != Some(b'E') {
            if self.peek() == Some(b'L') {
                // Literal template arg: L <type> <value> E
                self.pos += 1;
                let _ty = self.parse_type(depth + 1);
                let start = self.pos;
                while self.peek().is_some() && self.peek() != Some(b'E') {
                    self.pos += 1;
                }
                let val = self.src.get(start..self.pos)?;
                if self.peek() == Some(b'E') {
                    self.pos += 1;
                }
                args.push(val.to_string());
            } else if let Some(t) = self.parse_type(depth + 1) {
                args.push(t);
            } else {
                break;
            }
        }
        if self.peek() == Some(b'E') {
            self.pos += 1;
        }
        Some(format!("<{}>", args.join(", ")))
    }

    fn parse_nested_name(&mut self, depth: usize) -> Option<(String, bool)> {
        if depth > 12 || self.peek() != Some(b'N') {
            return None;
        }
        self.pos += 1;
        let mut is_const_method = false;
        while matches!(self.peek(), Some(b'r' | b'V' | b'K' | b'R' | b'O')) {
            if self.peek() == Some(b'K') {
                is_const_method = true;
            }
            self.pos += 1;
        }
        let mut parts: Vec<String> = Vec::new();
        while self.peek().is_some() && self.peek() != Some(b'E') {
            let p = self.peek()?;
            if p == b'S' {
                let s = self.parse_substitution()?;
                parts.push(s);
            } else if p == b'I' {
                let targs = self.parse_template_args(depth + 1)?;
                if let Some(last) = parts.last_mut() {
                    last.push_str(&targs);
                }
                let joined = parts.join("::");
                self.subs.push(joined);
            } else if p.is_ascii_digit() {
                let name = self.parse_source_name()?;
                parts.push(name);
                let joined = parts.join("::");
                self.subs.push(joined);
            } else if self.starts_with("C1") || self.starts_with("C2") || self.starts_with("C3") {
                self.pos += 2;
                let cls = self
                    .last_name
                    .split('<')
                    .next()
                    .unwrap_or("ctor")
                    .to_string();
                parts.push(cls);
            } else if self.starts_with("D0") || self.starts_with("D1") || self.starts_with("D2") {
                self.pos += 2;
                let cls = self
                    .last_name
                    .split('<')
                    .next()
                    .unwrap_or("dtor")
                    .to_string();
                parts.push(format!("~{cls}"));
            } else if let Some(op) = self.parse_operator() {
                parts.push(op);
            } else if p == b'L' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some(b'E') {
            self.pos += 1;
        }
        if parts.is_empty() {
            return None;
        }
        Some((parts.join("::"), is_const_method))
    }

    fn parse_type(&mut self, depth: usize) -> Option<String> {
        if depth > 14 {
            return None;
        }
        let p = self.peek()?;
        match p {
            b'P' => {
                self.pos += 1;
                let inner = self.parse_type(depth + 1)?;
                let out = format!("{inner}*");
                self.subs.push(out.clone());
                Some(out)
            }
            b'R' => {
                self.pos += 1;
                let inner = self.parse_type(depth + 1)?;
                let out = format!("{inner}&");
                self.subs.push(out.clone());
                Some(out)
            }
            b'O' => {
                self.pos += 1;
                let inner = self.parse_type(depth + 1)?;
                let out = format!("{inner}&&");
                self.subs.push(out.clone());
                Some(out)
            }
            b'K' => {
                self.pos += 1;
                let inner = self.parse_type(depth + 1)?;
                let out = format!("const {inner}");
                self.subs.push(out.clone());
                Some(out)
            }
            b'V' => {
                self.pos += 1;
                let inner = self.parse_type(depth + 1)?;
                let out = format!("volatile {inner}");
                self.subs.push(out.clone());
                Some(out)
            }
            b'r' => {
                self.pos += 1;
                let inner = self.parse_type(depth + 1)?;
                Some(format!("{inner} restrict"))
            }
            b'N' => {
                let (name, _) = self.parse_nested_name(depth + 1)?;
                Some(name)
            }
            b'S' => {
                let mut s = self.parse_substitution()?;
                if self.peek() == Some(b'I') {
                    if let Some(targs) = self.parse_template_args(depth + 1) {
                        s.push_str(&targs);
                        self.subs.push(s.clone());
                    }
                }
                Some(s)
            }
            b'0'..=b'9' => {
                let mut name = self.parse_source_name()?;
                self.subs.push(name.clone());
                if self.peek() == Some(b'I') {
                    if let Some(targs) = self.parse_template_args(depth + 1) {
                        name.push_str(&targs);
                        self.subs.push(name.clone());
                    }
                }
                Some(name)
            }
            b'F' => {
                // Function pointer type
                self.pos += 1;
                let ret = self.parse_type(depth + 1).unwrap_or_else(|| "void".into());
                let mut ps = Vec::new();
                while self.peek().is_some() && self.peek() != Some(b'E') {
                    if let Some(t) = self.parse_type(depth + 1) {
                        ps.push(t);
                    } else {
                        break;
                    }
                }
                if self.peek() == Some(b'E') {
                    self.pos += 1;
                }
                Some(format!("{ret}({})", ps.join(", ")))
            }
            b'A' => {
                self.pos += 1;
                let len = self.parse_number().unwrap_or(0);
                if self.peek() == Some(b'_') {
                    self.pos += 1;
                }
                let elem = self.parse_type(depth + 1)?;
                Some(format!("{elem}[{len}]"))
            }
            _ => {
                self.bump();
                let b = match p {
                    b'v' => "void",
                    b'w' => "wchar_t",
                    b'b' => "bool",
                    b'c' => "char",
                    b'a' => "signed char",
                    b'h' => "unsigned char",
                    b's' => "short",
                    b't' => "unsigned short",
                    b'i' => "int",
                    b'j' => "unsigned int",
                    b'l' => "long",
                    b'm' => "unsigned long",
                    b'x' => "long long",
                    b'y' => "unsigned long long",
                    b'n' => "__int128",
                    b'o' => "unsigned __int128",
                    b'f' => "float",
                    b'd' => "double",
                    b'e' => "long double",
                    b'z' => "...",
                    b'D' => {
                        let sub = self.bump().unwrap_or(b'n');
                        match sub {
                            b'n' => "std::nullptr_t",
                            b's' => "char16_t",
                            b'i' => "char32_t",
                            b'u' => "char8_t",
                            _ => "auto",
                        }
                    }
                    _ => return None,
                };
                Some(b.to_string())
            }
        }
    }
}

fn demangle_itanium(rest: &str) -> Option<String> {
    if !rest.is_ascii() {
        return None;
    }
    let mut p = ItaniumParser::new(rest);

    // Special names: vtable, typeinfo, guard variable, thunks
    let prefix = if p.starts_with("TV") {
        p.pos += 2;
        Some("vtable for ")
    } else if p.starts_with("TI") {
        p.pos += 2;
        Some("typeinfo for ")
    } else if p.starts_with("TS") {
        p.pos += 2;
        Some("typeinfo name for ")
    } else if p.starts_with("TT") {
        p.pos += 2;
        Some("VTT for ")
    } else if p.starts_with("GV") {
        p.pos += 2;
        Some("guard variable for ")
    } else if p.starts_with("Th") || p.starts_with("Tv") {
        p.pos += 2;
        while p.peek().is_some() && p.peek() != Some(b'_') {
            p.pos += 1;
        }
        if p.peek() == Some(b'_') {
            p.pos += 1;
        }
        Some("non-virtual thunk to ")
    } else {
        None
    };

    if p.peek() == Some(b'L') {
        p.pos += 1;
    }

    let (mut name, is_const) = if p.peek() == Some(b'N') {
        p.parse_nested_name(0)?
    } else if p.peek() == Some(b'S') {
        let s = p.parse_substitution()?;
        (s, false)
    } else if p.peek().is_some_and(|c| c.is_ascii_digit()) {
        let mut s = p.parse_source_name()?;
        p.subs.push(s.clone());
        if p.peek() == Some(b'I') {
            if let Some(targs) = p.parse_template_args(0) {
                s.push_str(&targs);
            }
        }
        (s, false)
    } else {
        return None;
    };

    if let Some(pre) = prefix {
        return Some(format!("{pre}{name}"));
    }

    // Parse parameter types if remaining bytes exist
    if p.pos < p.src.len() {
        let mut params = Vec::new();
        while p.pos < p.src.len() {
            let before = p.pos;
            if let Some(t) = p.parse_type(0) {
                params.push(t);
            } else {
                break;
            }
            if p.pos == before {
                break;
            }
        }
        if !params.is_empty() {
            let p_str = if params.len() == 1 && params[0] == "void" {
                String::new()
            } else {
                params.join(", ")
            };
            name.push('(');
            name.push_str(&p_str);
            name.push(')');
            if is_const {
                name.push_str(" const");
            }
        }
    }

    Some(name)
}

fn demangle_msvc(raw: &str) -> Option<String> {
    let s = raw.strip_prefix('?')?;
    if s.is_empty() || !s.is_ascii() {
        return None;
    }

    let mut pos = 0usize;
    let bytes = s.as_bytes();

    // Special operator / ctor / dtor prefix
    let special = if s.starts_with("?0") {
        pos = 2;
        Some("ctor")
    } else if s.starts_with("?1") {
        pos = 2;
        Some("dtor")
    } else if s.starts_with("?2") {
        pos = 2;
        Some("operator new")
    } else if s.starts_with("?3") {
        pos = 2;
        Some("operator delete")
    } else if s.starts_with("?4") {
        pos = 2;
        Some("operator=")
    } else if s.starts_with("?8") {
        pos = 2;
        Some("operator==")
    } else if s.starts_with("?9") {
        pos = 2;
        Some("operator!=")
    } else if s.starts_with("?A") {
        pos = 2;
        Some("operator[]")
    } else if s.starts_with("?R") {
        pos = 2;
        Some("operator()")
    } else if s.starts_with("?_7") {
        pos = 3;
        Some("vftable")
    } else if s.starts_with("?_U") {
        pos = 3;
        Some("operator new[]")
    } else if s.starts_with("?_V") {
        pos = 3;
        Some("operator delete[]")
    } else {
        None
    };

    // Collect `@`-terminated qualified name components up to `@@`
    let mut comps = Vec::new();
    while pos < bytes.len() {
        if bytes[pos] == b'@' {
            pos += 1;
            break;
        }
        let start = pos;
        while pos < bytes.len() && bytes[pos] != b'@' {
            pos += 1;
        }
        let comp = &s[start..pos];
        if !comp.is_empty() {
            comps.push(comp.to_string());
        }
        if pos < bytes.len() && bytes[pos] == b'@' {
            pos += 1;
        }
    }

    if comps.is_empty() && special.is_none() {
        return None;
    }

    // Reverse scope components (MSVC writes leaf first, namespaces last)
    comps.reverse();
    if let Some(sp) = special {
        let leaf = match sp {
            "ctor" => comps.last().cloned().unwrap_or_else(|| "ctor".into()),
            "dtor" => format!(
                "~{}",
                comps.last().cloned().unwrap_or_else(|| "dtor".into())
            ),
            other => other.to_string(),
        };
        comps.push(leaf);
    }

    let full_name = comps.join("::");
    if full_name.is_empty() {
        return None;
    }

    // Parse simplified MSVC function signature if present after `@@`
    let tail = &s[pos..];
    if tail.is_empty() {
        return Some(full_name);
    }
    // Check for function marker (Y = free func, Q/S/U/E/I/M = member func)
    let first = tail.as_bytes()[0];
    if matches!(first, b'Y' | b'Q' | b'S' | b'U' | b'E' | b'I' | b'M' | b'A') {
        let mut tpos = 1;
        // Skip `E` (64-bit __ptr64) and access/const qualifiers
        if tail.as_bytes().get(tpos) == Some(&b'E') {
            tpos += 1;
        }
        if matches!(tail.as_bytes().get(tpos), Some(b'A' | b'B' | b'C' | b'D')) {
            tpos += 1;
        }
        // Calling convention char (A=cdecl, E=thiscall, G=stdcall, I=fastcall)
        if matches!(
            tail.as_bytes().get(tpos),
            Some(b'A' | b'E' | b'G' | b'I' | b'Q')
        ) {
            tpos += 1;
        }
        let (ret_ty, next_pos) = if matches!(special, Some("ctor" | "dtor")) {
            // Ctor/dtor return type is '@'
            if tail.as_bytes().get(tpos) == Some(&b'@') {
                (None, tpos + 1)
            } else {
                (None, tpos)
            }
        } else {
            parse_msvc_type(tail, tpos)
        };
        let mut ppos = next_pos;
        let mut params = Vec::new();
        while ppos < tail.len() {
            let b = tail.as_bytes()[ppos];
            if b == b'@' || b == b'Z' {
                break;
            }
            if b == b'X' && params.is_empty() {
                break;
            }
            let (ty, np) = parse_msvc_type(tail, ppos);
            if np == ppos {
                break;
            }
            if let Some(t) = ty {
                params.push(t);
            }
            ppos = np;
        }
        let sig = format!("{full_name}({})", params.join(", "));
        return Some(match ret_ty {
            Some(rt) => format!("{rt} {sig}"),
            None => sig,
        });
    }

    Some(full_name)
}

const MAX_MSVC_TYPE_DEPTH: usize = 64;

fn parse_msvc_type(s: &str, pos: usize) -> (Option<String>, usize) {
    parse_msvc_type_depth(s, pos, 0)
}

fn parse_msvc_type_depth(s: &str, pos: usize, depth: usize) -> (Option<String>, usize) {
    let bytes = s.as_bytes();
    if pos >= bytes.len() || depth >= MAX_MSVC_TYPE_DEPTH {
        return (None, pos.min(bytes.len()));
    }
    match bytes[pos] {
        b'X' => (Some("void".into()), pos + 1),
        b'C' => (Some("signed char".into()), pos + 1),
        b'D' => (Some("char".into()), pos + 1),
        b'E' => (Some("unsigned char".into()), pos + 1),
        b'F' => (Some("short".into()), pos + 1),
        b'G' => (Some("unsigned short".into()), pos + 1),
        b'H' => (Some("int".into()), pos + 1),
        b'I' => (Some("unsigned int".into()), pos + 1),
        b'J' => (Some("long".into()), pos + 1),
        b'K' => (Some("unsigned long".into()), pos + 1),
        b'M' => (Some("float".into()), pos + 1),
        b'N' => (Some("double".into()), pos + 1),
        b'_' if pos + 1 < bytes.len() => {
            let t = match bytes[pos + 1] {
                b'N' => "bool",
                b'J' => "int64_t",
                b'K' => "uint64_t",
                b'W' => "wchar_t",
                _ => "int",
            };
            (Some(t.into()), pos + 2)
        }
        b'P' | b'Q' | b'A' => {
            let is_ref = bytes[pos] == b'A';
            let mut np = pos + 1;
            if bytes.get(np) == Some(&b'E') {
                np += 1; // __ptr64
            }
            let is_const = bytes.get(np) == Some(&b'B');
            if matches!(bytes.get(np), Some(b'A' | b'B' | b'C' | b'D')) {
                np += 1;
            }
            let (inner, end) = parse_msvc_type_depth(s, np, depth + 1);
            let inner = inner.unwrap_or_else(|| "void".into());
            let suffix = if is_ref { "&" } else { "*" };
            let full = if is_const {
                format!("const {inner}{suffix}")
            } else {
                format!("{inner}{suffix}")
            };
            (Some(full), end)
        }
        b'U' | b'V' => {
            // struct / class name up to `@@`
            let mut np = pos + 1;
            let mut parts = Vec::new();
            while np < bytes.len() && bytes[np] != b'@' {
                let st = np;
                while np < bytes.len() && bytes[np] != b'@' {
                    np += 1;
                }
                if let Some(part) = s.get(st..np) {
                    parts.push(part.to_string());
                }
                if bytes.get(np) == Some(&b'@') {
                    np += 1;
                }
            }
            if bytes.get(np) == Some(&b'@') {
                np += 1;
            }
            parts.reverse();
            (Some(parts.join("::")), np)
        }
        _ => (None, pos + 1),
    }
}
