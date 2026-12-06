use gpui::{
    ClipboardItem, Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::ui::state::{ActiveModal, BottomTab, SearchMode, SidebarTab, ViewMode};
use crate::ui::theme::{self, ThemeId, c, ca};
use crate::ui::workspace::VoidWorkspace;
use void_reverse::core::types::XrefKind;

pub struct PaletteCmd {
    pub label: &'static str,
    pub category: &'static str,
    pub shortcut: &'static str,
    pub exec: fn(&mut VoidWorkspace, &mut Window, &mut Context<VoidWorkspace>),
}

pub fn palette_commands() -> &'static [PaletteCmd] {
    static CMDS: &[PaletteCmd] = &[
        PaletteCmd {
            label: "Open Binary File...",
            category: "File",
            shortcut: "Ctrl+O",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.open_binary_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Save Project (.vrev / .voidproj)",
            category: "File",
            shortcut: "Ctrl+S",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.save_project_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Load Project...",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.load_project_dialog(cx);
            },
        },
        PaletteCmd {
            label: "Export Full Pseudo-C (.c)",
            category: "File",
            shortcut: "Ctrl+Shift+E",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.export_all_c(cx);
            },
        },
        PaletteCmd {
            label: "Export Disassembly (.asm)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.export_disasm_asm(cx);
            },
        },
        PaletteCmd {
            label: "Export Symbols (.json)",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.export_symbols_json(cx);
            },
        },
        PaletteCmd {
            label: "Export Patched Binary",
            category: "File",
            shortcut: "",
            exec: |w, win, cx| {
                w.close_modal(win, cx);
                w.export_patched_binary(cx);
            },
        },
        PaletteCmd {
            label: "Go To Address / Symbol",
            category: "Jump",
            shortcut: "G",
            exec: |w, win, cx| w.open_modal(ActiveModal::GoTo, win, cx),
        },
        PaletteCmd {
            label: "Cross References (XREFs) Popup",
            category: "Jump",
            shortcut: "X",
            exec: |w, win, cx| {
                let va = w.state.current_va;
                w.open_modal(ActiveModal::Xrefs(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Rename Function / Symbol",
            category: "Edit",
            shortcut: "N",
            exec: |w, win, cx| {
                let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                w.open_modal(ActiveModal::Rename(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Set Function Prototype / Retype",
            category: "Types",
            shortcut: "Y",
            exec: |w, win, cx| {
                let va = w.state.selected_func_va.unwrap_or(w.state.current_va);
                w.open_modal(ActiveModal::Retype(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Add C Struct / Local Type",
            category: "Types",
            shortcut: "",
            exec: |w, win, cx| w.open_modal(ActiveModal::AddStruct, win, cx),
        },
        PaletteCmd {
            label: "Inline Comment at Cursor",
            category: "Edit",
            shortcut: ";",
            exec: |w, win, cx| {
                let va = w.state.current_va;
                w.open_modal(ActiveModal::Comment(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Patch Bytes at Cursor",
            category: "Edit",
            shortcut: "Ctrl+E",
            exec: |w, win, cx| {
                let va = w.state.current_va;
                w.open_modal(ActiveModal::PatchBytes(va), win, cx);
            },
        },
        PaletteCmd {
            label: "Generate Unique Signature (SigMaker)",
            category: "Analysis",
            shortcut: "",
            exec: |w, win, cx| {
                let va = w.state.current_va;
                w.open_sigmaker(va, win, cx);
            },
        },
        PaletteCmd {
            label: "Search AOB / Byte Pattern",
            category: "Search",
            shortcut: "Alt+B",
            exec: |w, win, cx| w.open_modal(ActiveModal::AobScan, win, cx),
        },
        PaletteCmd {
            label: "Search Text / Strings",
            category: "Search",
            shortcut: "Alt+T",
            exec: |w, win, cx| w.open_modal(ActiveModal::TextSearch, win, cx),
        },
        PaletteCmd {
            label: "View: Overview Dashboard",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Overview;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Split (Disasm + Decompile)",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Split;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Disassembly",
            category: "View",
            shortcut: "Tab",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Disasm;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Decompiler (Pseudo-C)",
            category: "View",
            shortcut: "Tab",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Decompile;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Control Flow Graph (CFG)",
            category: "View",
            shortcut: "Space",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Graph;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Call Graph",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::CallGraph;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Hex Editor",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Hex;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "View: Local Types / Structs",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.view_mode = ViewMode::Types;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Toggle Utility Drawer",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.show_bottom = !w.state.show_bottom;
                w.state.bottom_tab = BottomTab::AobSearch;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Open Command Console",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.show_bottom = true;
                w.state.bottom_tab = BottomTab::Console;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Open Names Table",
            category: "View",
            shortcut: "",
            exec: |w, win, cx| {
                w.state.show_sidebar = true;
                w.state.sidebar_tab = SidebarTab::Names;
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Theme: Carbon Graphite",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.set_theme(ThemeId::Carbon, cx);
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Theme: IDA Classic Dark",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.set_theme(ThemeId::IdaDark, cx);
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Theme: Binary Ninja Charcoal",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.set_theme(ThemeId::BinjaCharcoal, cx);
                w.close_modal(win, cx);
            },
        },
        PaletteCmd {
            label: "Check for Updates...",
            category: "Options",
            shortcut: "",
            exec: |w, win, cx| {
                w.open_update_modal_and_check(win, cx);
            },
        },
    ];
    CMDS
}

pub fn filtered_palette_indices(query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    palette_commands()
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            q.is_empty()
                || c.label.to_ascii_lowercase().contains(&q)
                || c.category.to_ascii_lowercase().contains(&q)
                || c.shortcut.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect()
}

#[derive(Clone)]
pub struct ModalXrefRow {
    pub dir: &'static str,
    pub kind_label: &'static str,
    pub kind_col: u32,
    pub target_va: u64,
    pub context: String,
    pub detail: String,
}

pub fn collect_modal_xrefs(ws: &VoidWorkspace, va: u64, filter: &str) -> Vec<ModalXrefRow> {
    let t = theme::p();
    let Some(analysis) = &ws.state.analysis else {
        return Vec::new();
    };
    let s = &ws.state;
    let q = filter.trim().to_ascii_lowercase();
    let mut rows = Vec::new();

    let func_va = analysis.function_at(va).map(|f| f.va);
    let mut to_entries = analysis.xrefs_to.get(&va).cloned().unwrap_or_default();
    if let Some(fva) = func_va
        && fva != va
        && let Some(fe) = analysis.xrefs_to.get(&fva)
    {
        for x in fe {
            if !to_entries.iter().any(|e| e.from_va == x.from_va && e.to_va == x.to_va) {
                to_entries.push(x.clone());
            }
        }
    }

    for x in to_entries {
        let (kl, kc) = xref_kind_style(x.kind, t);
        let ctx = x
            .from_func_va
            .and_then(|fv| s.resolve_name_at_va(fv))
            .unwrap_or_else(|| format!("0x{:x}", x.from_va));
        rows.push(ModalXrefRow {
            dir: "TO",
            kind_label: kl,
            kind_col: kc,
            target_va: x.from_va,
            context: ctx,
            detail: x.insn_text,
        });
    }

    let mut from_entries = analysis.xrefs_from.get(&va).cloned().unwrap_or_default();
    if from_entries.is_empty()
        && let Some(fva) = func_va
        && let Some(f) = analysis.function_at(fva)
    {
        for &callee in f.callees.iter().take(64) {
            from_entries.push(void_reverse::core::types::XrefEntry {
                from_va: fva,
                from_func_va: Some(fva),
                to_va: callee,
                kind: XrefKind::Call,
                insn_text: s
                    .resolve_name_at_va(callee)
                    .unwrap_or_else(|| format!("sub_{callee:x}")),
            });
        }
        for &sva in f.string_refs.iter().take(64) {
            let preview = s
                .string_at_va(sva)
                .map(|st| format!("\"{}\"", st.value.chars().take(48).collect::<String>()))
                .unwrap_or_else(|| format!("0x{sva:x}"));
            from_entries.push(void_reverse::core::types::XrefEntry {
                from_va: fva,
                from_func_va: Some(fva),
                to_va: sva,
                kind: XrefKind::StringRef,
                insn_text: preview,
            });
        }
    }

    for x in from_entries {
        let (kl, kc) = xref_kind_style(x.kind, t);
        let ctx = s
            .resolve_name_at_va(x.to_va)
            .unwrap_or_else(|| format!("0x{:x}", x.to_va));
        rows.push(ModalXrefRow {
            dir: "FROM",
            kind_label: kl,
            kind_col: kc,
            target_va: x.to_va,
            context: ctx,
            detail: x.insn_text,
        });
    }

    if q.is_empty() {
        rows
    } else {
        rows.into_iter()
            .filter(|r| {
                r.context.to_ascii_lowercase().contains(&q)
                    || r.detail.to_ascii_lowercase().contains(&q)
                    || r.kind_label.to_ascii_lowercase().contains(&q)
                    || r.dir.to_ascii_lowercase().contains(&q)
                    || format!("{:x}", r.target_va).contains(&q)
            })
            .collect()
    }
}

fn xref_kind_style(kind: XrefKind, t: &theme::ThemePalette) -> (&'static str, u32) {
    match kind {
        XrefKind::Call => ("CALL", t.syn_symbol),
        XrefKind::Jump => ("JMP", t.syn_ctrl),
        XrefKind::CondJump => ("JCC", t.syn_ctrl),
        XrefKind::DataRead => ("READ", t.syn_load_store),
        XrefKind::DataWrite => ("WRIT", t.status_warn),
        XrefKind::AddressLoad => ("LEA", t.syn_load_store),
        XrefKind::StringRef => ("STR", t.syn_string),
    }
}

pub fn render_modal_overlay(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> Option<gpui::AnyElement> {
    let modal = ws.state.modal.clone();
    if matches!(modal, ActiveModal::None) {
        return None;
    }
    let t = theme::p();

    let (title, hint, action_label, card_w) = match &modal {
        ActiveModal::GoTo => (
            "Go To Address / Symbol".to_string(),
            "Hex VA (0x1c8ac0), file offset (off:0x200), or function/export name",
            "Jump",
            520.0,
        ),
        ActiveModal::Xrefs(va) => {
            let sym = ws
                .state
                .resolve_name_at_va(*va)
                .unwrap_or_else(|| format!("0x{va:08X}"));
            (
                format!("Cross References — {sym} (0x{va:08X})"),
                "Filter by VA, function, or kind · Up/Down + Enter to jump",
                "",
                660.0,
            )
        }
        ActiveModal::Rename(va) => (
            format!("Rename Symbol @ 0x{va:08X}"),
            "New identifier (leave empty to restore default name)",
            "Apply",
            480.0,
        ),
        ActiveModal::Comment(va) => (
            format!("Inline Comment @ 0x{va:08X}"),
            "Repeatable annotation text (leave empty to clear)",
            "Save",
            500.0,
        ),
        ActiveModal::Retype(va) => (
            format!("Edit Function Prototype / Type @ 0x{va:08X}"),
            "C declaration e.g. int64_t init_ctx(void* ctx, uint32_t flags)",
            "Apply",
            560.0,
        ),
        ActiveModal::AddStruct => (
            "Define C Struct / Local Type".to_string(),
            "Single-line C struct e.g. struct MyCtx { uint32_t magic; void* vtbl; uint64_t len; };",
            "Add Type",
            600.0,
        ),
        ActiveModal::AobScan => (
            "AOB / Byte Pattern Scan".to_string(),
            "Hex bytes with ?? wildcards (e.g. FD 7B ?? A9 ?? ?? ?? 91)",
            "Scan",
            520.0,
        ),
        ActiveModal::TextSearch => (
            "Text / String Search".to_string(),
            "Substring across decoded ASCII / UTF-8 / UTF-16 strings & symbols",
            "Search",
            520.0,
        ),
        ActiveModal::PatchBytes(va) => (
            format!("Patch Bytes @ 0x{va:08X}"),
            "Space-separated hex bytes (e.g. 1F 20 03 D5 or 90 90 90) — live re-disassembly",
            "Patch",
            520.0,
        ),
        ActiveModal::SigMaker(va) => (
            format!("Signature Generator (SigMaker) @ 0x{va:08X}"),
            "Unique IDA-style wildcard AOB pattern (relative offsets auto-masked)",
            "",
            580.0,
        ),
        ActiveModal::Update => (
            "SOFTWARE UPDATE".to_string(),
            "GitHub Releases auto-updater (Velopack / Portable ZIP)",
            "",
            580.0,
        ),
        ActiveModal::ErrorReport { title, .. } => (
            title.clone(),
            "Void-Reverse caught an error / crash and preserved your session",
            "",
            640.0,
        ),
        ActiveModal::CommandPalette => (
            "Command Palette".to_string(),
            "Type to filter · Up/Down + Enter to execute",
            "",
            540.0,
        ),
        ActiveModal::None => return None,
    };

    let body: gpui::AnyElement = match &modal {
        ActiveModal::CommandPalette => render_command_palette(ws, window, cx).into_any_element(),
        ActiveModal::Xrefs(va) => render_xrefs_modal(ws, *va, window, cx).into_any_element(),
        ActiveModal::SigMaker(_) => render_sigmaker_modal(ws, cx).into_any_element(),
        ActiveModal::Update => {
            crate::ui::update_modal::render_update_modal(ws, cx).into_any_element()
        }
        ActiveModal::ErrorReport {
            title,
            cause,
            details,
            log_path,
        } => render_error_report_modal(title, cause, details, log_path.as_deref(), cx)
            .into_any_element(),
        _ => div()
            .flex()
            .flex_col()
            .gap(px(9.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(c(t.text_secondary))
                    .child(hint),
            )
            .child(ws.state.modal_input.render(
                "modal-text-input",
                window,
                cx,
                |this, window, cx| {
                    this.state.modal_input.focus.focus(window);
                    cx.notify();
                },
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("modal-cancel")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(2.0))
                            .bg(c(t.bg_elevated))
                            .border_1()
                            .border_color(c(t.border))
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(t.text_secondary))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(t.bg_hover)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, window, cx| {
                                    this.close_modal(window, cx);
                                }),
                            )
                            .child("Cancel (Esc)"),
                    )
                    .child(
                        div()
                            .id("modal-submit")
                            .px(px(12.0))
                            .py(px(4.0))
                            .rounded(px(2.0))
                            .bg(c(t.accent_dim))
                            .border_1()
                            .border_color(c(t.accent))
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(t.accent))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(t.bg_hover)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, window, cx| {
                                    this.submit_modal(window, cx);
                                }),
                            )
                            .child(format!("{action_label} (Enter)")),
                    ),
            )
            .into_any_element(),
    };

    Some(
        div()
            .id("modal-backdrop")
            .absolute()
            .inset_0()
            .bg(ca(0x000000, 0x9C))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(86.0))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.close_modal(window, cx);
                }),
            )
            .child(
                div()
                    .id("modal-card")
                    .w(px(card_w))
                    .bg(c(t.bg_panel))
                    .border_1()
                    .border_color(c(t.border))
                    .rounded(px(2.0))
                    .p(px(14.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(MouseButton::Left, |_ev, _w, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .pb(px(7.0))
                            .border_b_1()
                            .border_color(c(t.border))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_ellipsis()
                                    .whitespace_nowrap()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(12.0))
                                    .text_color(c(t.text_primary))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(9.5))
                                    .text_color(c(t.text_muted))
                                    .child("ESC"),
                            ),
                    )
                    .child(body),
            )
            .into_any_element(),
    )
}

fn render_command_palette(
    ws: &VoidWorkspace,
    window: &Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let indices = filtered_palette_indices(&ws.state.modal_input.value);
    let sel_idx = if indices.is_empty() {
        0
    } else {
        ws.state.modal_selected_idx.min(indices.len() - 1)
    };
    let cmds = palette_commands();

    div()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(ws.state.modal_input.render(
            "palette-filter-input",
            window,
            cx,
            |this, window, cx| {
                this.state.modal_input.focus.focus(window);
                cx.notify();
            },
        ))
        .child(
            div()
                .id("cmd-pal-scroll")
                .flex()
                .flex_col()
                .gap(px(1.0))
                .pt(px(2.0))
                .pb(px(6.0))
                .max_h(px(332.0))
                .overflow_y_scroll()
                .border_1()
                .border_color(c(t.border_subtle))
                .bg(c(t.bg_base))
                .children(indices.into_iter().enumerate().map(|(pos, cmd_i)| {
                    let cmd = &cmds[cmd_i];
                    let active = pos == sel_idx;
                    let exec = cmd.exec;
                    div()
                        .id(("cmd-pal", cmd_i))
                        .h(px(26.0))
                        .px(px(9.0))
                        .bg(if active {
                            c(t.bg_selected)
                        } else if pos % 2 == 1 {
                            c(t.bg_row_alt)
                        } else {
                            c(t.bg_base)
                        })
                        .border_l_2()
                        .border_color(if active {
                            c(t.accent)
                        } else {
                            ca(t.border, 0)
                        })
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, window, cx| {
                                exec(this, window, cx);
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .min_w_0()
                                .child(
                                    div()
                                        .w(px(52.0))
                                        .flex_shrink_0()
                                        .font_family(theme::FONT_MONO)
                                        .text_size(px(9.5))
                                        .text_color(c(t.text_muted))
                                        .child(cmd.category),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(c(t.text_primary))
                                        .whitespace_nowrap()
                                        .child(cmd.label),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.0))
                                .text_color(c(t.text_muted))
                                .child(cmd.shortcut),
                        )
                })),
        )
}

fn render_xrefs_modal(
    ws: &VoidWorkspace,
    va: u64,
    window: &Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let rows = collect_modal_xrefs(ws, va, &ws.state.modal_input.value);
    let total = rows.len();
    let sel_idx = if rows.is_empty() {
        0
    } else {
        ws.state.modal_selected_idx.min(rows.len() - 1)
    };

    div()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(div().flex_1().child(ws.state.modal_input.render(
                    "xrefs-filter-input",
                    window,
                    cx,
                    |this, window, cx| {
                        this.state.modal_input.focus.focus(window);
                        cx.notify();
                    },
                )))
                .child(
                    div()
                        .flex_shrink_0()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.0))
                        .text_color(c(t.text_muted))
                        .child(format!("{total} refs")),
                ),
        )
        .child(
            div()
                .h(px(20.0))
                .px(px(8.0))
                .bg(c(t.bg_surface))
                .border_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .gap(px(8.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(9.0))
                .text_color(c(t.text_muted))
                .child(div().w(px(34.0)).child("DIR"))
                .child(div().w(px(36.0)).child("KIND"))
                .child(div().w(px(74.0)).child("ADDRESS"))
                .child(div().w(px(160.0)).child("FUNCTION"))
                .child(div().flex_1().child("INSTRUCTION / PREVIEW")),
        )
        .child(if rows.is_empty() {
            div()
                .h(px(120.0))
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border_subtle))
                .flex()
                .items_center()
                .justify_center()
                .font_family(theme::FONT_MONO)
                .text_size(px(11.0))
                .text_color(c(t.text_muted))
                .child("No cross-references found")
                .into_any_element()
        } else {
            div()
                .id("xref-modal-scroll")
                .max_h(px(310.0))
                .overflow_y_scroll()
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border_subtle))
                .flex()
                .flex_col()
                .children(rows.into_iter().take(200).enumerate().map(|(i, r)| {
                    let active = i == sel_idx;
                    let target = r.target_va;
                    div()
                        .id(("xref-mod-row", i))
                        .h(px(23.0))
                        .px(px(8.0))
                        .bg(if active {
                            c(t.bg_selected)
                        } else if i % 2 == 1 {
                            c(t.bg_row_alt)
                        } else {
                            c(t.bg_base)
                        })
                        .border_l_2()
                        .border_color(if active {
                            c(t.accent)
                        } else {
                            ca(t.border, 0)
                        })
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .cursor_pointer()
                        .hover(|s| s.bg(c(t.bg_hover)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, window, cx| {
                                this.close_modal(window, cx);
                                this.jump_to_va(target, true, cx);
                            }),
                        )
                        .child(
                            div()
                                .w(px(34.0))
                                .flex_shrink_0()
                                .text_size(px(9.0))
                                .text_color(if r.dir == "TO" {
                                    c(t.accent_warm)
                                } else {
                                    c(t.accent)
                                })
                                .child(r.dir),
                        )
                        .child(
                            div()
                                .w(px(36.0))
                                .flex_shrink_0()
                                .text_center()
                                .rounded(px(1.5))
                                .bg(ca(r.kind_col, 0x20))
                                .text_size(px(9.0))
                                .text_color(c(r.kind_col))
                                .child(r.kind_label),
                        )
                        .child(
                            div()
                                .w(px(74.0))
                                .flex_shrink_0()
                                .text_color(c(t.syn_address))
                                .child(format!("0x{target:08x}")),
                        )
                        .child(
                            div()
                                .w(px(164.0))
                                .flex_shrink_0()
                                .pr(px(8.0))
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.syn_symbol))
                                .child(r.context),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .text_color(c(t.text_secondary))
                                .child(r.detail),
                        )
                }))
                .into_any_element()
        })
}

fn render_error_report_modal(
    title: &str,
    cause: &str,
    details: &str,
    log_path: Option<&str>,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let full_report = format!(
        "Title: {title}\nCause: {cause}\nLog: {}\n\n{details}",
        log_path.unwrap_or("(not written)")
    );
    let log_display = log_path.map(|s| s.to_string());

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        // Prominent Cause banner
        .child(
            div()
                .p(px(10.0))
                .bg(ca(t.status_err, 0x1A))
                .border_1()
                .border_color(c(t.status_err))
                .rounded(px(2.0))
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.status_err))
                        .child("CRASH / ERROR CAUSE"),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.5))
                        .text_color(c(t.text_primary))
                        .child(cause.to_string()),
                ),
        )
        // Scrollable diagnostic details / stack trace
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child("DIAGNOSTIC DETAILS / STACK TRACE"),
                )
                .child(
                    div()
                        .id("err-details-scroll")
                        .max_h(px(210.0))
                        .overflow_y_scroll()
                        .p(px(9.0))
                        .bg(c(t.bg_base))
                        .border_1()
                        .border_color(c(t.border_subtle))
                        .rounded(px(2.0))
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .children(details.lines().take(60).map(|line| {
                            div()
                                .text_color(c(t.text_secondary))
                                .child(line.to_string())
                        })),
                ),
        )
        // Log file path footer + action buttons
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .pt(px(2.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(9.5))
                        .text_color(c(t.text_muted))
                        .child(match log_display {
                            Some(p) => format!("Log: {p}"),
                            None => "Crash log: %LOCALAPPDATA%\\Void-Reverse\\crash.log".to_string(),
                        }),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("err-copy-btn")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(2.0))
                                .bg(c(t.bg_elevated))
                                .border_1()
                                .border_color(c(t.border))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_primary))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            full_report.clone(),
                                        ));
                                        this.set_status("Copied crash diagnostic report to clipboard", false, cx);
                                    }),
                                )
                                .child("Copy Report"),
                        )
                        .child(
                            div()
                                .id("err-dismiss-btn")
                                .px(px(12.0))
                                .py(px(4.0))
                                .rounded(px(2.0))
                                .bg(c(t.accent_dim))
                                .border_1()
                                .border_color(c(t.accent))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.accent))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, window, cx| {
                                        this.close_modal(window, cx);
                                    }),
                                )
                                .child("Dismiss (Esc)"),
                        ),
                ),
        )
}

fn render_sigmaker_modal(
    ws: &VoidWorkspace,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let t = theme::p();
    let pat = ws.state.sigmaker_pattern.clone();
    let pat_copy = pat.clone();
    let pat_scan = pat.clone();
    let matches = ws.state.sigmaker_matches;
    let unique_col = if matches == 1 {
        t.status_ok
    } else if matches > 1 {
        t.status_warn
    } else {
        t.status_err
    };
    let status_text = if matches == 1 {
        "UNIQUE (1 match in image)".to_string()
    } else {
        format!("{matches} matches in image")
    };

    div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .p(px(10.0))
                .bg(c(t.bg_base))
                .border_1()
                .border_color(c(t.border))
                .rounded(px(2.0))
                .font_family(theme::FONT_MONO)
                .text_size(px(11.5))
                .text_color(c(t.syn_immediate))
                .child(if pat.is_empty() {
                    "Unable to build signature at current VA".to_string()
                } else {
                    pat
                }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .text_color(c(unique_col))
                        .child(status_text),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("sig-copy-btn")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(2.0))
                                .bg(c(t.bg_elevated))
                                .border_1()
                                .border_color(c(t.border))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.text_primary))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, window, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            pat_copy.clone(),
                                        ));
                                        this.set_status("Copied AOB signature to clipboard", false, cx);
                                        this.close_modal(window, cx);
                                    }),
                                )
                                .child("Copy Pattern"),
                        )
                        .child(
                            div()
                                .id("sig-scan-btn")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(2.0))
                                .bg(c(t.accent_dim))
                                .border_1()
                                .border_color(c(t.accent))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(t.accent))
                                .cursor_pointer()
                                .hover(|s| s.bg(c(t.bg_hover)))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, window, cx| {
                                        this.close_modal(window, cx);
                                        this.state.show_bottom = true;
                                        this.state.bottom_tab = BottomTab::AobSearch;
                                        this.state.search_mode = SearchMode::Aob;
                                        this.state.aob_input.set_value(pat_scan.clone());
                                        this.start_aob_scan(pat_scan.clone(), cx);
                                    }),
                                )
                                .child("Scan in Drawer"),
                        ),
                ),
        )
}
