use std::sync::atomic::{AtomicU8, Ordering};

use gpui::{IntoElement, PathBuilder, Rgba, Styled, canvas, point, px, rgb, rgba};
use void_reverse::core::types::Architecture;

pub const FONT_UI: &str = "Segoe UI";
pub const FONT_MONO: &str = "Consolas";

// Unified corner radius scale across Void-Reverse chrome & surfaces
#[allow(dead_code)]
pub const RADIUS_BADGE: f32 = 2.0;
#[allow(dead_code)]
pub const RADIUS_CONTROL: f32 = 4.0;
#[allow(dead_code)]
pub const RADIUS_MODAL: f32 = 6.0;
#[allow(dead_code)]
pub const RADIUS_PILL: f32 = 999.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThemeId {
    Carbon = 0,
    IdaDark = 1,
    BinjaCharcoal = 2,
}

impl ThemeId {
    pub const ALL: [ThemeId; 3] = [ThemeId::Carbon, ThemeId::IdaDark, ThemeId::BinjaCharcoal];

    pub fn label(self) -> &'static str {
        match self {
            ThemeId::Carbon => "Carbon Graphite",
            ThemeId::IdaDark => "IDA Classic Dark",
            ThemeId::BinjaCharcoal => "Binary Ninja Charcoal",
        }
    }

    #[allow(dead_code)]
    pub fn cli_name(self) -> &'static str {
        match self {
            ThemeId::Carbon => "carbon",
            ThemeId::IdaDark => "ida",
            ThemeId::BinjaCharcoal => "binja",
        }
    }

    pub fn from_cli(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "carbon" | "graphite" | "default" => Some(ThemeId::Carbon),
            "ida" | "idadark" | "classic" => Some(ThemeId::IdaDark),
            "binja" | "charcoal" | "bn" => Some(ThemeId::BinjaCharcoal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    // Structural workstation surfaces (neutral graphite, zero SaaS glow)
    pub bg_titlebar: u32,
    pub bg_base: u32,
    pub bg_surface: u32,
    pub bg_panel: u32,
    pub bg_elevated: u32,
    pub bg_hover: u32,
    pub bg_selected: u32,
    pub bg_sync: u32,
    pub bg_token_hl: u32,
    pub bg_row_alt: u32,

    // Crisp 1px borders
    pub border: u32,
    pub border_subtle: u32,
    pub border_active: u32,

    // Text hierarchy
    pub text_primary: u32,
    pub text_secondary: u32,
    pub text_muted: u32,

    // Disciplined technical accents
    pub accent: u32,
    pub accent_dim: u32,
    pub accent_warm: u32,

    // Semantic RE syntax colors (low-chroma, 8-hour readable)
    pub syn_address: u32,
    pub syn_bytes: u32,
    pub syn_ctrl: u32,
    pub syn_load_store: u32,
    pub syn_arith: u32,
    pub syn_register: u32,
    pub syn_immediate: u32,
    pub syn_string: u32,
    pub syn_symbol: u32,
    pub syn_comment: u32,
    pub syn_keyword: u32,
    pub syn_type: u32,
    pub syn_operator: u32,
    pub syn_punct: u32,
    pub syn_label: u32,

    // Status & CFG edges
    pub status_ok: u32,
    pub status_warn: u32,
    pub status_err: u32,
    pub edge_true: u32,
    pub edge_false: u32,
    pub edge_uncond: u32,
    pub edge_indirect: u32,

    // IDA-style Binary Navigation Band semantics
    pub nav_func: u32,
    pub nav_export: u32,
    pub nav_thunk: u32,
    pub nav_string: u32,
    pub nav_data: u32,
    pub nav_unexplored: u32,
    pub nav_cursor: u32,
}

pub const PALETTE_CARBON: ThemePalette = ThemePalette {
    bg_titlebar: 0x0D0E11,
    bg_base: 0x111215,
    bg_surface: 0x16181D,
    bg_panel: 0x191B20,
    bg_elevated: 0x20232B,
    bg_hover: 0x272B35,
    bg_selected: 0x233246,
    bg_sync: 0x1C2634,
    bg_token_hl: 0x2F3D50,
    bg_row_alt: 0x14161B,

    border: 0x2B303B,
    border_subtle: 0x20242C,
    border_active: 0x5E97D1,

    text_primary: 0xE2E5EC,
    text_secondary: 0xA1A8B6,
    text_muted: 0x7D8596,

    accent: 0x6BA4DC,
    accent_dim: 0x1C2D3F,
    accent_warm: 0xD8A860,

    syn_address: 0x828B9E,
    syn_bytes: 0x747C8F,
    syn_ctrl: 0xD98492,
    syn_load_store: 0x7FAAD9,
    syn_arith: 0xAE9CD9,
    syn_register: 0xD6B076,
    syn_immediate: 0x80BE95,
    syn_string: 0x9FBD80,
    syn_symbol: 0x7EB8CC,
    syn_comment: 0x7E8899,
    syn_keyword: 0xCE8FA9,
    syn_type: 0x80ACCC,
    syn_operator: 0xA4ABB9,
    syn_punct: 0x7C8496,
    syn_label: 0xD9AC62,

    status_ok: 0x72B086,
    status_warn: 0xD8A860,
    status_err: 0xD47272,
    edge_true: 0x67AC7D,
    edge_false: 0xCE6A6A,
    edge_uncond: 0x689CD0,
    edge_indirect: 0xA38DCE,

    nav_func: 0x4A7DB2,
    nav_export: 0x5DA6BC,
    nav_thunk: 0x9276BC,
    nav_string: 0x6F9D68,
    nav_data: 0x948058,
    nav_unexplored: 0x22262E,
    nav_cursor: 0xE8BC60,
};

pub const PALETTE_IDA_DARK: ThemePalette = ThemePalette {
    bg_titlebar: 0x161616,
    bg_base: 0x1D1D1D,
    bg_surface: 0x242425,
    bg_panel: 0x282829,
    bg_elevated: 0x323234,
    bg_hover: 0x3B3B3E,
    // Warm amber-slate selection harmonizing with gold accent (no cold-blue clash)
    bg_selected: 0x3D3524,
    bg_sync: 0x302B1E,
    bg_token_hl: 0x4A4326,
    bg_row_alt: 0x212122,

    border: 0x3D3D40,
    border_subtle: 0x2F2F31,
    border_active: 0xD9B15F,

    text_primary: 0xE2E2E2,
    text_secondary: 0xACACAC,
    text_muted: 0x8C8C8C,

    accent: 0xE0B866,
    accent_dim: 0x3A311E,
    accent_warm: 0xE8C47E,

    syn_address: 0x969FA9,
    syn_bytes: 0x838383,
    syn_ctrl: 0xD892D3,
    syn_load_store: 0x68B0EC,
    syn_arith: 0x9CDCFE,
    syn_register: 0xE3D79F,
    syn_immediate: 0xB5CEA8,
    syn_string: 0xCE9178,
    syn_symbol: 0x56CFB6,
    syn_comment: 0x7AA665,
    syn_keyword: 0x62A3DC,
    syn_type: 0x56CFB6,
    syn_operator: 0xC4C4C4,
    syn_punct: 0x929292,
    syn_label: 0xE5C37E,

    status_ok: 0x76A860,
    status_warn: 0xE0B866,
    status_err: 0xDC7272,
    edge_true: 0x68B478,
    edge_false: 0xDC7272,
    edge_uncond: 0xD9B15F,
    edge_indirect: 0xC88CC3,

    nav_func: 0x548FC8,
    nav_export: 0x52CCB3,
    nav_thunk: 0xB480C4,
    nav_string: 0xCE9178,
    nav_data: 0xB29B62,
    nav_unexplored: 0x313133,
    nav_cursor: 0xF2CC60,
};

pub const PALETTE_BINJA: ThemePalette = ThemePalette {
    // Cooler Nordic-slate hierarchy clearly distinguished from Carbon Graphite
    bg_titlebar: 0x111720,
    bg_base: 0x161D28,
    bg_surface: 0x1C2533,
    bg_panel: 0x202A3A,
    bg_elevated: 0x293649,
    bg_hover: 0x324156,
    bg_selected: 0x25445E,
    bg_sync: 0x1E374D,
    bg_token_hl: 0x324D64,
    bg_row_alt: 0x1A222F,

    border: 0x344357,
    border_subtle: 0x273344,
    border_active: 0x76CCF2,

    text_primary: 0xE5ECF4,
    text_secondary: 0xA6B5CB,
    text_muted: 0x8293AD,

    accent: 0x76CCF2,
    accent_dim: 0x1B394F,
    accent_warm: 0xEEDBA8,

    syn_address: 0x899BB4,
    syn_bytes: 0x7486A1,
    syn_ctrl: 0xE5939B,
    syn_load_store: 0x76CCF2,
    syn_arith: 0xBFAEE8,
    syn_register: 0xF0DFB0,
    syn_immediate: 0x9CDAA8,
    syn_string: 0xB1D99B,
    syn_symbol: 0x76CCF2,
    syn_comment: 0x8596AF,
    syn_keyword: 0xE5939B,
    syn_type: 0x90D5C0,
    syn_operator: 0xB0BCD0,
    syn_punct: 0x8292A9,
    syn_label: 0xECCB88,

    status_ok: 0x8ED2A2,
    status_warn: 0xECCB88,
    status_err: 0xE58791,
    edge_true: 0x82CC96,
    edge_false: 0xDF838D,
    edge_uncond: 0x76CCF2,
    edge_indirect: 0xBFAEE8,

    nav_func: 0x569CC8,
    nav_export: 0x7ED1BC,
    nav_thunk: 0xAC92D0,
    nav_string: 0x8EC580,
    nav_data: 0xB8A372,
    nav_unexplored: 0x293546,
    nav_cursor: 0xF5D77D,
};

static ACTIVE_THEME: AtomicU8 = AtomicU8::new(0);

#[inline]
pub fn set_active_theme(id: ThemeId) {
    ACTIVE_THEME.store(id as u8, Ordering::Relaxed);
}

#[inline]
pub fn active_theme() -> ThemeId {
    match ACTIVE_THEME.load(Ordering::Relaxed) {
        1 => ThemeId::IdaDark,
        2 => ThemeId::BinjaCharcoal,
        _ => ThemeId::Carbon,
    }
}

#[inline]
pub fn palette(id: ThemeId) -> &'static ThemePalette {
    match id {
        ThemeId::Carbon => &PALETTE_CARBON,
        ThemeId::IdaDark => &PALETTE_IDA_DARK,
        ThemeId::BinjaCharcoal => &PALETTE_BINJA,
    }
}

#[inline]
pub fn p() -> &'static ThemePalette {
    palette(active_theme())
}

// Backward-compatible Carbon Graphite constants (prefer `theme::p()` for live theme switching)
#[allow(dead_code)]
pub const BG_BASE: u32 = PALETTE_CARBON.bg_base;
#[allow(dead_code)]
pub const BG_SURFACE: u32 = PALETTE_CARBON.bg_surface;
#[allow(dead_code)]
pub const BG_PANEL: u32 = PALETTE_CARBON.bg_panel;
#[allow(dead_code)]
pub const BG_ELEVATED: u32 = PALETTE_CARBON.bg_elevated;
#[allow(dead_code)]
pub const BG_HOVER: u32 = PALETTE_CARBON.bg_hover;
#[allow(dead_code)]
pub const BG_SELECTED: u32 = PALETTE_CARBON.bg_selected;
#[allow(dead_code)]
pub const BG_ROW_ALT: u32 = PALETTE_CARBON.bg_row_alt;

#[allow(dead_code)]
pub const BORDER: u32 = PALETTE_CARBON.border;
#[allow(dead_code)]
pub const BORDER_SUBTLE: u32 = PALETTE_CARBON.border_subtle;
#[allow(dead_code)]
pub const BORDER_ACTIVE: u32 = PALETTE_CARBON.border_active;

#[allow(dead_code)]
pub const TEXT_PRIMARY: u32 = PALETTE_CARBON.text_primary;
#[allow(dead_code)]
pub const TEXT_SECONDARY: u32 = PALETTE_CARBON.text_secondary;
#[allow(dead_code)]
pub const TEXT_MUTED: u32 = PALETTE_CARBON.text_muted;

#[allow(dead_code)]
pub const ACCENT: u32 = PALETTE_CARBON.accent;
#[allow(dead_code)]
pub const ACCENT_DIM: u32 = PALETTE_CARBON.accent_dim;

#[allow(dead_code)]
pub const SYN_ADDRESS: u32 = PALETTE_CARBON.syn_address;
#[allow(dead_code)]
pub const SYN_CTRL: u32 = PALETTE_CARBON.syn_ctrl;
#[allow(dead_code)]
pub const SYN_LOAD_STORE: u32 = PALETTE_CARBON.syn_load_store;
#[allow(dead_code)]
pub const SYN_ARITH: u32 = PALETTE_CARBON.syn_arith;
#[allow(dead_code)]
pub const SYN_REGISTER: u32 = PALETTE_CARBON.syn_register;
#[allow(dead_code)]
pub const SYN_IMMEDIATE: u32 = PALETTE_CARBON.syn_immediate;
#[allow(dead_code)]
pub const SYN_STRING: u32 = PALETTE_CARBON.syn_string;
#[allow(dead_code)]
pub const SYN_SYMBOL: u32 = PALETTE_CARBON.syn_symbol;
#[allow(dead_code)]
pub const SYN_COMMENT: u32 = PALETTE_CARBON.syn_comment;
#[allow(dead_code)]
pub const SYN_KEYWORD: u32 = PALETTE_CARBON.syn_keyword;
#[allow(dead_code)]
pub const SYN_TYPE: u32 = PALETTE_CARBON.syn_type;
#[allow(dead_code)]
pub const SYN_OPERATOR: u32 = PALETTE_CARBON.syn_operator;
#[allow(dead_code)]
pub const SYN_PUNCT: u32 = PALETTE_CARBON.syn_punct;
#[allow(dead_code)]
pub const SYN_LABEL: u32 = PALETTE_CARBON.syn_label;

#[allow(dead_code)]
pub const STATUS_OK: u32 = PALETTE_CARBON.status_ok;
#[allow(dead_code)]
pub const STATUS_WARN: u32 = PALETTE_CARBON.status_warn;
#[allow(dead_code)]
pub const STATUS_ERR: u32 = PALETTE_CARBON.status_err;
#[allow(dead_code)]
pub const EDGE_TRUE: u32 = PALETTE_CARBON.edge_true;
#[allow(dead_code)]
pub const EDGE_FALSE: u32 = PALETTE_CARBON.edge_false;
#[allow(dead_code)]
pub const EDGE_UNCOND: u32 = PALETTE_CARBON.edge_uncond;
#[allow(dead_code)]
pub const EDGE_INDIRECT: u32 = PALETTE_CARBON.edge_indirect;

#[inline]
pub fn c(hex: u32) -> Rgba {
    rgb(hex)
}

#[inline]
pub fn ca(hex: u32, alpha: u8) -> Rgba {
    rgba((hex << 8) | (alpha as u32))
}

/// Consistent virtual address formatter used across sidebar, nav band, inspector, and drawer.
///
/// Formats at least 8 uppercase hex digits (`00401000`), automatically expanding to the exact
/// width of 64-bit user/kernel addresses (`1400019C0`, `7FF6A1B2C3D4`, `FFFFF80012340000`)
/// without noisy leading zeros or silent high-bit truncation.
#[inline]
pub fn format_va(va: u64, with_prefix: bool) -> String {
    if with_prefix {
        format!("0x{va:08X}")
    } else {
        format!("{va:08X}")
    }
}

/// Computes a safe monospace pixel column width for virtual addresses up to `max_va`
/// at ~10.0–10.5px Consolas so 64-bit / kernel VAs never clip mid-digit.
#[inline]
pub fn va_col_width(max_va: u64, with_prefix: bool) -> f32 {
    let hex_digits = if max_va == 0 {
        8
    } else {
        let bits = 64 - max_va.leading_zeros();
        ((bits as usize).div_ceil(4)).max(8)
    };
    let chars = hex_digits + if with_prefix { 2 } else { 0 };
    // Consolas at 10.0px is ~5.6px/char; 6.2px + 8px breathing room handles 125%-175% DPI safely.
    (chars as f32 * 6.2 + 8.0).ceil()
}

/// Explicit Unicode ellipsis truncation preventing GPUI 0.2.2 mid-glyph hard clipping.
pub fn truncate_ellipsis(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 1 {
        return "\u{2026}".to_string();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('\u{2026}');
    out
}

/// Middle truncation preserving both prefix and tail (ideal for file paths and mangled symbols).
#[allow(dead_code)]
pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 5 {
        return truncate_ellipsis(s, max_chars);
    }
    let keep = max_chars - 1;
    let head = keep / 2;
    let tail = keep - head;
    let mut out = String::with_capacity(max_chars + 2);
    out.extend(&chars[..head]);
    out.push('\u{2026}');
    out.extend(&chars[chars.len() - tail..]);
    out
}

/// Proper singular/plural label formatter (`"1 entry"` vs `"2 entries"`).
#[inline]
pub fn pluralize(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Architecture-tailored AOB pattern example for search placeholders.
pub fn arch_aob_example(arch: Option<&Architecture>) -> &'static str {
    match arch {
        Some(Architecture::X86_64) => "48 83 EC ??",
        Some(Architecture::X86) => "55 8B EC ??",
        Some(Architecture::AArch64) => "FD 7B ?? A9",
        Some(Architecture::Arm32) => "2D E9 ?? 4?",
        _ => "48 83 EC ??",
    }
}

/// Crisp vector `×` close glyph matching the window caption bar.
pub fn render_close_x_glyph(size_px: f32, color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();
            let pad = (w * 0.12).max(0.8);

            let mut p1 = PathBuilder::stroke(px(1.2));
            p1.move_to(point(px(x0 + pad), px(y0 + pad)));
            p1.line_to(point(px(x0 + w - pad), px(y0 + h - pad)));
            if let Ok(path) = p1.build() {
                window.paint_path(path, col);
            }

            let mut p2 = PathBuilder::stroke(px(1.2));
            p2.move_to(point(px(x0 + w - pad), px(y0 + pad)));
            p2.line_to(point(px(x0 + pad), px(y0 + h - pad)));
            if let Ok(path) = p2.build() {
                window.paint_path(path, col);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}

/// Crisp vector checkmark glyph for menus and checkboxes (never relies on font glyph fallback).
pub fn render_check_glyph(size_px: f32, color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut path = PathBuilder::stroke(px(1.4));
            path.move_to(point(px(x0 + w * 0.16), px(y0 + h * 0.54)));
            path.line_to(point(px(x0 + w * 0.42), px(y0 + h * 0.78)));
            path.line_to(point(px(x0 + w * 0.85), px(y0 + h * 0.24)));
            if let Ok(built) = path.build() {
                window.paint_path(built, col);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}

/// Crisp vector pop-out / expand-to-modal glyph (replaces confusing `[X]` text buttons).
pub fn render_popout_glyph(size_px: f32, color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            // Open square frame (bottom-left)
            let mut box_p = PathBuilder::stroke(px(1.05));
            box_p.move_to(point(px(x0 + w * 0.48), px(y0 + h * 0.20)));
            box_p.line_to(point(px(x0 + w * 0.16), px(y0 + h * 0.20)));
            box_p.line_to(point(px(x0 + w * 0.16), px(y0 + h * 0.84)));
            box_p.line_to(point(px(x0 + w * 0.80), px(y0 + h * 0.84)));
            box_p.line_to(point(px(x0 + w * 0.80), px(y0 + h * 0.52)));
            if let Ok(built) = box_p.build() {
                window.paint_path(built, col);
            }

            // Diagonal arrow to top-right
            let mut shaft = PathBuilder::stroke(px(1.1));
            shaft.move_to(point(px(x0 + w * 0.46), px(y0 + h * 0.54)));
            shaft.line_to(point(px(x0 + w * 0.84), px(y0 + h * 0.16)));
            if let Ok(built) = shaft.build() {
                window.paint_path(built, col);
            }

            let mut head = PathBuilder::stroke(px(1.1));
            head.move_to(point(px(x0 + w * 0.58), px(y0 + h * 0.16)));
            head.line_to(point(px(x0 + w * 0.84), px(y0 + h * 0.16)));
            head.line_to(point(px(x0 + w * 0.84), px(y0 + h * 0.42)));
            if let Ok(built) = head.build() {
                window.paint_path(built, col);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}

/// Crisp vector chevron glyph pointing down (expanded) or right (collapsed).
pub fn render_chevron_glyph(expanded: bool, size_px: f32, color_hex: u32) -> impl IntoElement {
    let col = c(color_hex);
    canvas(
        |_bounds, _window, _cx| (),
        move |bounds, _state, window, _cx| {
            let x0: f32 = bounds.origin.x.into();
            let y0: f32 = bounds.origin.y.into();
            let w: f32 = bounds.size.width.into();
            let h: f32 = bounds.size.height.into();

            let mut p = PathBuilder::stroke(px(1.2));
            if expanded {
                p.move_to(point(px(x0 + w * 0.20), px(y0 + h * 0.34)));
                p.line_to(point(px(x0 + w * 0.50), px(y0 + h * 0.66)));
                p.line_to(point(px(x0 + w * 0.80), px(y0 + h * 0.34)));
            } else {
                p.move_to(point(px(x0 + w * 0.34), px(y0 + h * 0.20)));
                p.line_to(point(px(x0 + w * 0.66), px(y0 + h * 0.50)));
                p.line_to(point(px(x0 + w * 0.34), px(y0 + h * 0.80)));
            }
            if let Ok(built) = p.build() {
                window.paint_path(built, col);
            }
        },
    )
    .w(px(size_px))
    .h(px(size_px))
    .flex_shrink_0()
}
