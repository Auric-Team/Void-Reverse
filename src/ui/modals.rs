use gpui::{
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::ui::state::{ActiveModal, BottomTab, ViewMode};
use crate::ui::theme::{self, c, ca};
use crate::ui::workspace::VoidWorkspace;

pub fn render_modal_overlay(
    ws: &mut VoidWorkspace,
    window: &mut Window,
    cx: &mut Context<VoidWorkspace>,
) -> Option<gpui::AnyElement> {
    let modal = ws.state.modal.clone();
    if matches!(modal, ActiveModal::None) {
        return None;
    }

    let (title, hint, action_label) = match &modal {
        ActiveModal::GoTo => (
            "Go To Address / Symbol".to_string(),
            "Enter hex VA (e.g. 0x1c8ac0 or 1c8ac0), symbol name, or function name",
            "Jump",
        ),
        ActiveModal::Rename(va) => (
            format!("Rename Symbol @ 0x{va:08X}"),
            "Enter new identifier (empty clears custom rename)",
            "Apply",
        ),
        ActiveModal::Comment(va) => (
            format!("Inline Comment @ 0x{va:08X}"),
            "Enter comment text (empty removes comment)",
            "Save",
        ),
        ActiveModal::AobScan => (
            "AOB Wildcard Pattern Scan".to_string(),
            "Hex bytes with ?? wildcards (e.g. FD 7B ?? A9 ?? ?? ?? 91)",
            "Scan",
        ),
        ActiveModal::PatchBytes(va) => (
            format!("Patch Bytes @ 0x{va:08X}"),
            "Space-separated hex bytes (e.g. 1F 20 03 D5 or 90 90)",
            "Patch",
        ),
        ActiveModal::CommandPalette => (
            "Command Palette".to_string(),
            "Click a command or press Esc to close",
            "",
        ),
        ActiveModal::None => return None,
    };

    let body = if matches!(modal, ActiveModal::CommandPalette) {
        render_command_palette(cx).into_any_element()
    } else {
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(c(theme::TEXT_SECONDARY))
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
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("modal-cancel")
                            .px(px(12.0))
                            .py(px(5.0))
                            .rounded(px(3.0))
                            .bg(c(theme::BG_ELEVATED))
                            .border_1()
                            .border_color(c(theme::BORDER))
                            .text_size(px(11.5))
                            .text_color(c(theme::TEXT_SECONDARY))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(theme::BG_HOVER)))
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
                            .px(px(14.0))
                            .py(px(5.0))
                            .rounded(px(3.0))
                            .bg(c(theme::ACCENT_DIM))
                            .border_1()
                            .border_color(c(theme::ACCENT))
                            .text_size(px(11.5))
                            .text_color(c(theme::ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(c(theme::BG_HOVER)))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, window, cx| {
                                    this.submit_modal(window, cx);
                                }),
                            )
                            .child(format!("{action_label} (Enter)")),
                    ),
            )
            .into_any_element()
    };

    Some(
        div()
            .id("modal-backdrop")
            .absolute()
            .inset_0()
            .bg(ca(0x000000, 0xA8))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, window, cx| {
                    this.close_modal(window, cx);
                }),
            )
            .child(
                div()
                    .id("modal-card")
                    .w(px(500.0))
                    .bg(c(theme::BG_PANEL))
                    .border_1()
                    .border_color(c(theme::BORDER))
                    .rounded(px(5.0))
                    .p(px(16.0))
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .on_mouse_down(MouseButton::Left, |_ev, _w, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .pb(px(8.0))
                            .border_b_1()
                            .border_color(c(theme::BORDER))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(c(theme::TEXT_PRIMARY))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .font_family(theme::FONT_MONO)
                                    .text_size(px(10.5))
                                    .text_color(c(theme::TEXT_MUTED))
                                    .child("ESC"),
                            ),
                    )
                    .child(body),
            )
            .into_any_element(),
    )
}

fn render_command_palette(cx: &mut Context<VoidWorkspace>) -> impl IntoElement {
    let cmds: Vec<(&'static str, &'static str, Box<dyn Fn(&mut VoidWorkspace, &mut Window, &mut Context<VoidWorkspace>)>)> = vec![
        ("Open Binary File...", "Ctrl+O", Box::new(|w, win, cx| { w.close_modal(win, cx); w.open_binary_dialog(cx); })),
        ("Go To Address / Symbol", "G", Box::new(|w, win, cx| { w.open_modal(ActiveModal::GoTo, win, cx); })),
        ("AOB Wildcard Scan", "Ctrl+Shift+F", Box::new(|w, win, cx| { w.open_modal(ActiveModal::AobScan, win, cx); })),
        ("Export Full Hex-Rays .c", "Ctrl+E", Box::new(|w, win, cx| { w.close_modal(win, cx); w.export_all_c(cx); })),
        ("Save Project (.voidproj)", "Ctrl+S", Box::new(|w, win, cx| { w.close_modal(win, cx); w.save_project_dialog(cx); })),
        ("Load Project (.voidproj)", "", Box::new(|w, win, cx| { w.close_modal(win, cx); w.load_project_dialog(cx); })),
        ("Export Patched Binary", "", Box::new(|w, win, cx| { w.close_modal(win, cx); w.export_patched_binary(cx); })),
        ("View: Split (Disasm + C)", "", Box::new(|w, win, cx| { w.state.view_mode = ViewMode::Split; w.close_modal(win, cx); })),
        ("View: Control Flow Graph", "Space", Box::new(|w, win, cx| { w.state.view_mode = ViewMode::Graph; w.close_modal(win, cx); })),
        ("View: Hex Dump", "", Box::new(|w, win, cx| { w.state.view_mode = ViewMode::Hex; w.close_modal(win, cx); })),
        ("Toggle Bottom Drawer", "", Box::new(|w, win, cx| { w.state.show_bottom = !w.state.show_bottom; w.state.bottom_tab = BottomTab::AobSearch; w.close_modal(win, cx); })),
    ];

    div()
        .id("cmd-pal-scroll")
        .flex()
        .flex_col()
        .gap(px(4.0))
        .max_h(px(340.0))
        .overflow_y_scroll()
        .children(cmds.into_iter().enumerate().map(|(i, (label, shortcut, act))| {
            div()
                .id(("cmd-pal", i))
                .px(px(10.0))
                .py(px(6.0))
                .rounded(px(3.0))
                .bg(c(theme::BG_SURFACE))
                .border_1()
                .border_color(c(theme::BORDER_SUBTLE))
                .flex()
                .items_center()
                .justify_between()
                .cursor_pointer()
                .hover(|s| s.bg(c(theme::BG_HOVER)))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _ev, window, cx| {
                        act(this, window, cx);
                    }),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(c(theme::TEXT_PRIMARY))
                        .child(label),
                )
                .child(
                    div()
                        .font_family(theme::FONT_MONO)
                        .text_size(px(10.5))
                        .text_color(c(theme::TEXT_MUTED))
                        .child(shortcut),
                )
        }))
}
