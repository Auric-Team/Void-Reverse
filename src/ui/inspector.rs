use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use void_reverse::core::types::XrefKind;
use crate::ui::state::ActiveModal;
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_inspector(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let s = &ws.state;
    let va = s.current_va;
    let compact = window.viewport_size().width < px(1240.0);

    let mut panel = div()
        .w(px(if compact { 216.0 } else { 272.0 }))
        .flex_shrink_0()
        .h_full()
        .flex()
        .flex_col()
        .bg(c(theme::BG_PANEL))
        .border_l_1()
        .border_color(c(theme::BORDER));

    let Some(analysis) = &s.analysis else {
        return panel.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(12.0))
                .text_color(c(theme::TEXT_MUTED))
                .child("Inspector idle"),
        );
    };

    let func = s.selected_func_va.and_then(|fv| analysis.function_at(fv));
    let is_bookmarked = s.annotations.bookmarks.contains(&va);
    let comment = s.annotations.comments.get(&va).cloned();

    // Header + Function Info
    panel = panel.child(
        div()
            .p(px(10.0))
            .border_b_1()
            .border_color(c(theme::BORDER))
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(c(theme::TEXT_MUTED))
                            .child("INSPECTOR"),
                    )
                    .child(
                        div()
                            .font_family(theme::FONT_MONO)
                            .text_size(px(11.0))
                            .text_color(c(theme::ACCENT))
                            .child(format!("0x{va:08X}")),
                    ),
            )
            .child(if let Some(f) = func {
                let name = s.display_func_name(f).to_string();
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .font_family(theme::FONT_MONO)
                            .text_size(px(12.5))
                            .text_color(c(theme::TEXT_PRIMARY))
                            .overflow_x_hidden()
                            .whitespace_nowrap()
                            .child(name),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .font_family(theme::FONT_MONO)
                            .text_size(px(10.5))
                            .text_color(c(theme::TEXT_SECONDARY))
                            .child(format!("Size: {}B", f.size))
                            .child(format!("Blocks: {}", f.block_count))
                            .child(format!("CC: {}", f.cyclomatic_complexity))
                            .child(format!("Insns: {}", f.insn_count)),
                    )
                    .into_any_element()
            } else {
                div()
                    .text_size(px(11.5))
                    .text_color(c(theme::TEXT_SECONDARY))
                    .child("Outside function boundary")
                    .into_any_element()
            })
            // Quick annotation buttons
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .pt(px(2.0))
                    .child(action_chip(
                        "insp-rename",
                        if compact { "Rename" } else { "Rename (N)" },
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            let target = this.state.selected_func_va.unwrap_or(this.state.current_va);
                            this.open_modal(ActiveModal::Rename(target), window, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-comment",
                        if compact { "Note" } else { "Comment (;)" },
                        false,
                        cx.listener(|this, _ev, window, cx| {
                            let target = this.state.current_va;
                            this.open_modal(ActiveModal::Comment(target), window, cx);
                        }),
                    ))
                    .child(action_chip(
                        "insp-bm",
                        if is_bookmarked {
                            "Unmark"
                        } else if compact {
                            "Mark"
                        } else {
                            "Bookmark"
                        },
                        is_bookmarked,
                        cx.listener(|this, _ev, _w, cx| {
                            this.toggle_bookmark(this.state.current_va, cx);
                        }),
                    )),
            )
            .when_some(comment, |d, cmt| {
                d.child(
                    div()
                        .mt(px(2.0))
                        .p(px(6.0))
                        .rounded(px(3.0))
                        .bg(c(theme::BG_SURFACE))
                        .border_1()
                        .border_color(c(theme::BORDER))
                        .font_family(theme::FONT_MONO)
                        .text_size(px(11.0))
                        .text_color(c(theme::SYN_COMMENT))
                        .child(format!("// {cmt}")),
                )
            }),
    );

    // XREFs TO current VA
    let xrefs_to = analysis.xrefs_to.get(&va).cloned().unwrap_or_default();
    let func_xrefs_to = if xrefs_to.is_empty() {
        func.and_then(|f| analysis.xrefs_to.get(&f.va).cloned())
            .unwrap_or_default()
    } else {
        xrefs_to
    };

    // XREFs FROM current VA / function
    let mut xrefs_from = analysis.xrefs_from.get(&va).cloned().unwrap_or_default();
    if xrefs_from.is_empty()
        && let Some(f) = func
    {
        for &callee in f.callees.iter().take(24) {
            xrefs_from.push(void_reverse::core::types::XrefEntry {
                from_va: f.va,
                from_func_va: Some(f.va),
                to_va: callee,
                kind: XrefKind::Call,
                insn_text: s
                    .resolve_name_at_va(callee)
                    .unwrap_or_else(|| format!("sub_{callee:x}")),
            });
        }
        for &str_va in f.string_refs.iter().take(24) {
            let preview = s
                .string_at_va(str_va)
                .map(|st| format!("\"{}\"", st.value.chars().take(36).collect::<String>()))
                .unwrap_or_else(|| format!("0x{str_va:x}"));
            xrefs_from.push(void_reverse::core::types::XrefEntry {
                from_va: f.va,
                from_func_va: Some(f.va),
                to_va: str_va,
                kind: XrefKind::StringRef,
                insn_text: preview,
            });
        }
    }

    panel = panel.child(
        div()
            .id("inspector-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .child(xref_section(
                "XREFs TO",
                &func_xrefs_to,
                true,
                s,
                cx,
            ))
            .child(xref_section(
                "XREFs FROM / CALLEES",
                &xrefs_from,
                false,
                s,
                cx,
            )),
    );

    panel
}

fn xref_section(
    title: &str,
    entries: &[void_reverse::core::types::XrefEntry],
    jump_to_from: bool,
    s: &crate::ui::state::WorkspaceState,
    cx: &mut Context<VoidWorkspace>,
) -> impl IntoElement {
    let total = entries.len();
    let shown: Vec<_> = entries.iter().take(80).cloned().collect();

    div()
        .flex()
        .flex_col()
        .border_b_1()
        .border_color(c(theme::BORDER))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .px(px(10.0))
                .py(px(6.0))
                .bg(c(theme::BG_SURFACE))
                .text_size(px(10.5))
                .text_color(c(theme::TEXT_SECONDARY))
                .child(title.to_string())
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_color(c(theme::TEXT_MUTED))
                        .child(format!("{total}")),
                ),
        )
        .child(if shown.is_empty() {
            div()
                .px(px(10.0))
                .py(px(8.0))
                .text_size(px(11.0))
                .text_color(c(theme::TEXT_MUTED))
                .child("None")
                .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .children(shown.into_iter().enumerate().map(|(i, x)| {
                    let target = if jump_to_from { x.from_va } else { x.to_va };
                    let kind_label = match x.kind {
                        XrefKind::Call => "CALL",
                        XrefKind::Jump => "JMP",
                        XrefKind::CondJump => "JCC",
                        XrefKind::DataRead => "READ",
                        XrefKind::DataWrite => "WRITE",
                        XrefKind::AddressLoad => "LEA",
                        XrefKind::StringRef => "STR",
                    };
                    let kind_col = match x.kind {
                        XrefKind::Call => theme::SYN_SYMBOL,
                        XrefKind::Jump | XrefKind::CondJump => theme::SYN_CTRL,
                        XrefKind::StringRef => theme::SYN_STRING,
                        _ => theme::SYN_LOAD_STORE,
                    };
                    let ctx_name = if jump_to_from {
                        x.from_func_va
                            .and_then(|fv| s.resolve_name_at_va(fv))
                            .unwrap_or_else(|| x.insn_text.clone())
                    } else {
                        x.insn_text.clone()
                    };
                    div()
                        .id(("xref-row", if jump_to_from { i } else { i + 10000 }))
                        .px(px(10.0))
                        .py(px(4.0))
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .cursor_pointer()
                        .hover(|st| st.bg(c(theme::BG_HOVER)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                this.jump_to_va(target, true, cx);
                            }),
                        )
                        .child(
                            div()
                                .px(px(3.0))
                                .rounded(px(2.0))
                                .bg(ca(kind_col, 0x24))
                                .font_family(theme::FONT_MONO)
                                .text_size(px(9.0))
                                .text_color(c(kind_col))
                                .child(kind_label),
                        )
                        .child(
                            div()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(10.5))
                                .text_color(c(theme::SYN_ADDRESS))
                                .child(format!("{target:08x}")),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_x_hidden()
                                .whitespace_nowrap()
                                .font_family(theme::FONT_MONO)
                                .text_size(px(11.0))
                                .text_color(c(theme::TEXT_SECONDARY))
                                .child(ctx_name),
                        )
                }))
                .into_any_element()
        })
}

fn action_chip(
    id: &'static str,
    label: &'static str,
    active: bool,
    on_click: impl Fn(&gpui::MouseDownEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px(px(7.0))
        .py(px(3.0))
        .rounded(px(3.0))
        .border_1()
        .border_color(if active {
            c(theme::ACCENT)
        } else {
            c(theme::BORDER)
        })
        .bg(if active {
            c(theme::ACCENT_DIM)
        } else {
            c(theme::BG_SURFACE)
        })
        .text_size(px(10.5))
        .text_color(if active {
            c(theme::ACCENT)
        } else {
            c(theme::TEXT_SECONDARY)
        })
        .cursor_pointer()
        .hover(|s| s.bg(c(theme::BG_HOVER)))
        .on_mouse_down(MouseButton::Left, on_click)
        .child(label)
}

trait DivWhenSome: Sized {
    fn when_some<T>(self, opt: Option<T>, f: impl FnOnce(Self, T) -> Self) -> Self {
        if let Some(v) = opt { f(self, v) } else { self }
    }
}
impl DivWhenSome for gpui::Div {}
