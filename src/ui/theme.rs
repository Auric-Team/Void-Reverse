use std::sync::atomic::{AtomicU8, Ordering};

use gpui::{Rgba, rgb, rgba};

pub const FONT_UI: &str = "Segoe UI";
pub const FONT_MONO: &str = "Consolas";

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
    bg_elevated: 0x20232A,
    bg_hover: 0x262A33,
    bg_selected: 0x233042,
    bg_sync: 0x1C2532,
    bg_token_hl: 0x2D394A,
    bg_row_alt: 0x14161A,

    border: 0x2A2E38,
    border_subtle: 0x1F222A,
    border_active: 0x5E97D1,

    text_primary: 0xDCDEE4,
    text_secondary: 0x959CA9,
    text_muted: 0x616876,

    accent: 0x6BA4DC,
    accent_dim: 0x1C2B3B,
    accent_warm: 0xD4A259,

    syn_address: 0x6D7484,
    syn_bytes: 0x565D6C,
    syn_ctrl: 0xD47D8B,
    syn_load_store: 0x7BA6D6,
    syn_arith: 0xA996D6,
    syn_register: 0xD2AA6E,
    syn_immediate: 0x7BB88F,
    syn_string: 0x9AB87A,
    syn_symbol: 0x78B4C8,
    syn_comment: 0x6E7685,
    syn_keyword: 0xC988A4,
    syn_type: 0x7AA6C9,
    syn_operator: 0x9CA3B2,
    syn_punct: 0x6A7180,
    syn_label: 0xD4A65A,

    status_ok: 0x6EAA82,
    status_warn: 0xD4A259,
    status_err: 0xCF6A6A,
    edge_true: 0x63A679,
    edge_false: 0xC96464,
    edge_uncond: 0x6498CC,
    edge_indirect: 0x9E88C9,

    nav_func: 0x4879AD,
    nav_export: 0x5CA3B8,
    nav_thunk: 0x8F72B8,
    nav_string: 0x6D9966,
    nav_data: 0x8F7C54,
    nav_unexplored: 0x24272F,
    nav_cursor: 0xE5B85C,
};

pub const PALETTE_IDA_DARK: ThemePalette = ThemePalette {
    bg_titlebar: 0x171717,
    bg_base: 0x1E1E1E,
    bg_surface: 0x252526,
    bg_panel: 0x282829,
    bg_elevated: 0x333335,
    bg_hover: 0x3A3A3D,
    bg_selected: 0x264463,
    bg_sync: 0x23384D,
    bg_token_hl: 0x454026,
    bg_row_alt: 0x212122,

    border: 0x3C3C3E,
    border_subtle: 0x2E2E30,
    border_active: 0x5DA9E9,

    text_primary: 0xDCDCDC,
    text_secondary: 0xA4A4A4,
    text_muted: 0x727272,

    accent: 0xE0B866,
    accent_dim: 0x3A311E,
    accent_warm: 0xE5C07B,

    syn_address: 0x86909C,
    syn_bytes: 0x6E6E6E,
    syn_ctrl: 0xD58BD0,
    syn_load_store: 0x5DA9E9,
    syn_arith: 0x9CDCFE,
    syn_register: 0xE0D49B,
    syn_immediate: 0xB5CEA8,
    syn_string: 0xCE9178,
    syn_symbol: 0x4EC9B0,
    syn_comment: 0x6A9955,
    syn_keyword: 0x569CD6,
    syn_type: 0x4EC9B0,
    syn_operator: 0xC0C0C0,
    syn_punct: 0x888888,
    syn_label: 0xE2C07A,

    status_ok: 0x6A9955,
    status_warn: 0xE0B866,
    status_err: 0xD96C6C,
    edge_true: 0x62B072,
    edge_false: 0xD96C6C,
    edge_uncond: 0x5DA9E9,
    edge_indirect: 0xC586C0,

    nav_func: 0x4F8BC4,
    nav_export: 0x4EC9B0,
    nav_thunk: 0xB07CC0,
    nav_string: 0xCE9178,
    nav_data: 0xA8925C,
    nav_unexplored: 0x323234,
    nav_cursor: 0xF0CA5E,
};

pub const PALETTE_BINJA: ThemePalette = ThemePalette {
    bg_titlebar: 0x14181E,
    bg_base: 0x1A1E25,
    bg_surface: 0x20252E,
    bg_panel: 0x242A34,
    bg_elevated: 0x2D3542,
    bg_hover: 0x353F4E,
    bg_selected: 0x294158,
    bg_sync: 0x223648,
    bg_token_hl: 0x36495B,
    bg_row_alt: 0x1D222A,

    border: 0x363F4D,
    border_subtle: 0x2A313D,
    border_active: 0x7CCAEF,

    text_primary: 0xE2E7EE,
    text_secondary: 0x9FAAC0,
    text_muted: 0x6B778D,

    accent: 0x7CCAEF,
    accent_dim: 0x1E394B,
    accent_warm: 0xEEDBA8,

    syn_address: 0x7B889E,
    syn_bytes: 0x606C80,
    syn_ctrl: 0xE28E96,
    syn_load_store: 0x7CCAEF,
    syn_arith: 0xBBA8E4,
    syn_register: 0xEEDBA8,
    syn_immediate: 0x9AD8A6,
    syn_string: 0xAED698,
    syn_symbol: 0x7CCAEF,
    syn_comment: 0x788498,
    syn_keyword: 0xE28E96,
    syn_type: 0x8ED1BC,
    syn_operator: 0xAAB5C7,
    syn_punct: 0x758196,
    syn_label: 0xEAC884,

    status_ok: 0x8ED0A0,
    status_warn: 0xEAC884,
    status_err: 0xE2848E,
    edge_true: 0x80CA94,
    edge_false: 0xDC7F89,
    edge_uncond: 0x7CCAEF,
    edge_indirect: 0xBBA8E4,

    nav_func: 0x5A99C2,
    nav_export: 0x7ECDB8,
    nav_thunk: 0xA88ECC,
    nav_string: 0x8CC27E,
    nav_data: 0xB49F6E,
    nav_unexplored: 0x2D3542,
    nav_cursor: 0xF4D57A,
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
