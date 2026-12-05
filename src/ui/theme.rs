use gpui::{Rgba, rgb, rgba};

pub const FONT_UI: &str = "Segoe UI";
pub const FONT_MONO: &str = "Consolas";

// Core obsidian-graphite surfaces
pub const BG_BASE: u32 = 0x0B0D12;
pub const BG_SURFACE: u32 = 0x11151E;
pub const BG_PANEL: u32 = 0x151A25;
pub const BG_ELEVATED: u32 = 0x1C2230;
pub const BG_HOVER: u32 = 0x202738;
pub const BG_SELECTED: u32 = 0x1A2C44;
pub const BG_ROW_ALT: u32 = 0x0E121A;

// Crisp 1px borders
pub const BORDER: u32 = 0x232B3B;
pub const BORDER_SUBTLE: u32 = 0x19202D;
pub const BORDER_ACTIVE: u32 = 0x38BDF8;

// Text hierarchy
pub const TEXT_PRIMARY: u32 = 0xE6ECF5;
pub const TEXT_SECONDARY: u32 = 0x8B95A8;
pub const TEXT_MUTED: u32 = 0x566177;

// Single restrained accent
pub const ACCENT: u32 = 0x38BDF8;
pub const ACCENT_DIM: u32 = 0x10334A;

// Semantic RE syntax colors
pub const SYN_ADDRESS: u32 = 0x64748B;
pub const SYN_CTRL: u32 = 0xF472B6;
pub const SYN_LOAD_STORE: u32 = 0x60A5FA;
pub const SYN_ARITH: u32 = 0xA78BFA;
pub const SYN_REGISTER: u32 = 0xE5C07B;
pub const SYN_IMMEDIATE: u32 = 0x34D399;
pub const SYN_STRING: u32 = 0x98C379;
pub const SYN_SYMBOL: u32 = 0x38BDF8;
pub const SYN_COMMENT: u32 = 0x6B7280;
pub const SYN_KEYWORD: u32 = 0xF472B6;
pub const SYN_TYPE: u32 = 0x60A5FA;
pub const SYN_OPERATOR: u32 = 0x94A3B8;
pub const SYN_PUNCT: u32 = 0x64748B;
pub const SYN_LABEL: u32 = 0xFBBF24;

// Status & CFG edge colors
pub const STATUS_OK: u32 = 0x34D399;
pub const STATUS_WARN: u32 = 0xFBBF24;
pub const STATUS_ERR: u32 = 0xF87171;
pub const EDGE_TRUE: u32 = 0x34D399;
pub const EDGE_FALSE: u32 = 0xF87171;
pub const EDGE_UNCOND: u32 = 0x38BDF8;
pub const EDGE_INDIRECT: u32 = 0xA78BFA;

#[inline]
pub fn c(hex: u32) -> Rgba {
    rgb(hex)
}

#[inline]
pub fn ca(hex: u32, alpha: u8) -> Rgba {
    rgba((hex << 8) | (alpha as u32))
}
