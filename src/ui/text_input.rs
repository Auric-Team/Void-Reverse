use gpui::{
    ClipboardItem, Context, ElementId, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Styled, Window, div, px,
};

use crate::ui::theme::{self, c};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextInputOutcome {
    Ignored,
    Changed,
    Submit,
    Cancel,
}

#[derive(Clone)]
pub struct TextInputState {
    pub value: String,
    pub cursor: usize,
    pub placeholder: String,
    pub monospace: bool,
    pub focus: FocusHandle,
}

impl TextInputState {
    pub fn new(placeholder: impl Into<String>, monospace: bool, focus: FocusHandle) -> Self {
        Self {
            value: String::new(),
            cursor: 0,
            placeholder: placeholder.into(),
            monospace,
            focus,
        }
    }

    pub fn set_value(&mut self, value: impl Into<String>) {
        self.value = value.into();
        self.cursor = self.value.len();
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
    }

    fn clamp_cursor(&mut self) {
        if self.cursor > self.value.len() {
            self.cursor = self.value.len();
        }
        while self.cursor > 0 && !self.value.is_char_boundary(self.cursor) {
            self.cursor -= 1;
        }
    }

    fn prev_char_boundary(&self, pos: usize) -> usize {
        if pos == 0 {
            return 0;
        }
        let mut i = pos - 1;
        while i > 0 && !self.value.is_char_boundary(i) {
            i -= 1;
        }
        i
    }

    fn next_char_boundary(&self, pos: usize) -> usize {
        if pos >= self.value.len() {
            return self.value.len();
        }
        let mut i = pos + 1;
        while i < self.value.len() && !self.value.is_char_boundary(i) {
            i += 1;
        }
        i
    }

    pub fn handle_key_down<V: 'static>(
        &mut self,
        ev: &KeyDownEvent,
        cx: &mut Context<V>,
    ) -> TextInputOutcome {
        self.clamp_cursor();
        let ks = &ev.keystroke;
        let key = ks.key.as_str();

        if key == "enter" {
            return TextInputOutcome::Submit;
        }
        if key == "escape" {
            return TextInputOutcome::Cancel;
        }

        if ks.modifiers.control {
            match key {
                "v" | "V" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        let clean: String = text
                            .chars()
                            .filter(|ch| *ch != '\r' && *ch != '\n')
                            .collect();
                        if !clean.is_empty() {
                            self.value.insert_str(self.cursor, &clean);
                            self.cursor += clean.len();
                            return TextInputOutcome::Changed;
                        }
                    }
                    return TextInputOutcome::Ignored;
                }
                "c" | "C" => {
                    if !self.value.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.value.clone()));
                    }
                    return TextInputOutcome::Ignored;
                }
                "u" | "U" | "backspace" => {
                    if !self.value.is_empty() {
                        self.clear();
                        return TextInputOutcome::Changed;
                    }
                    return TextInputOutcome::Ignored;
                }
                "a" | "A" => {
                    self.cursor = self.value.len();
                    return TextInputOutcome::Ignored;
                }
                _ => return TextInputOutcome::Ignored,
            }
        }

        if ks.modifiers.alt {
            return TextInputOutcome::Ignored;
        }

        match key {
            "backspace" => {
                if self.cursor > 0 {
                    let prev = self.prev_char_boundary(self.cursor);
                    self.value.drain(prev..self.cursor);
                    self.cursor = prev;
                    return TextInputOutcome::Changed;
                }
                TextInputOutcome::Ignored
            }
            "delete" => {
                if self.cursor < self.value.len() {
                    let next = self.next_char_boundary(self.cursor);
                    self.value.drain(self.cursor..next);
                    return TextInputOutcome::Changed;
                }
                TextInputOutcome::Ignored
            }
            "left" => {
                self.cursor = self.prev_char_boundary(self.cursor);
                TextInputOutcome::Ignored
            }
            "right" => {
                self.cursor = self.next_char_boundary(self.cursor);
                TextInputOutcome::Ignored
            }
            "home" => {
                self.cursor = 0;
                TextInputOutcome::Ignored
            }
            "end" => {
                self.cursor = self.value.len();
                TextInputOutcome::Ignored
            }
            "space" => {
                self.value.insert(self.cursor, ' ');
                self.cursor += 1;
                TextInputOutcome::Changed
            }
            _ => {
                let text = ks
                    .key_char
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| (key.chars().count() == 1).then_some(key));
                if let Some(s) = text {
                    let clean: String = s.chars().filter(|ch| !ch.is_control()).collect();
                    if !clean.is_empty() {
                        self.value.insert_str(self.cursor, &clean);
                        self.cursor += clean.len();
                        return TextInputOutcome::Changed;
                    }
                }
                TextInputOutcome::Ignored
            }
        }
    }

    pub fn render<V: 'static>(
        &self,
        id: impl Into<ElementId>,
        window: &Window,
        cx: &mut Context<V>,
        on_focus_click: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
    ) -> impl IntoElement {
        let is_focused = self.focus.is_focused(window);
        let border_col = if is_focused {
            c(theme::BORDER_ACTIVE)
        } else {
            c(theme::BORDER)
        };
        let font = if self.monospace {
            theme::FONT_MONO
        } else {
            theme::FONT_UI
        };

        let mut cursor = self.cursor.min(self.value.len());
        while cursor > 0 && !self.value.is_char_boundary(cursor) {
            cursor -= 1;
        }
        let (before, after) = self.value.split_at(cursor);

        div()
            .id(id)
            .track_focus(&self.focus)
            .flex()
            .items_center()
            .h(px(26.0))
            .px(px(8.0))
            .bg(c(theme::BG_BASE))
            .border_1()
            .border_color(border_col)
            .rounded(px(3.0))
            .font_family(font)
            .text_size(px(12.0))
            .overflow_x_hidden()
            .cursor_text()
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(move |this, _ev, window, cx| {
                    on_focus_click(this, window, cx);
                }),
            )
            .child(if self.value.is_empty() && !is_focused {
                div()
                    .text_color(c(theme::TEXT_MUTED))
                    .child(self.placeholder.clone())
                    .into_any_element()
            } else if self.value.is_empty() && is_focused {
                div()
                    .flex()
                    .items_center()
                    .child(
                        div()
                            .w(px(1.5))
                            .h(px(14.0))
                            .bg(c(theme::ACCENT))
                            .mr(px(2.0)),
                    )
                    .child(
                        div()
                            .text_color(c(theme::TEXT_MUTED))
                            .child(self.placeholder.clone()),
                    )
                    .into_any_element()
            } else {
                let mut row = div().flex().items_center().text_color(c(theme::TEXT_PRIMARY));
                if !before.is_empty() {
                    row = row.child(before.to_string());
                }
                if is_focused {
                    row = row.child(div().w(px(1.5)).h(px(14.0)).bg(c(theme::ACCENT)));
                }
                if !after.is_empty() {
                    row = row.child(after.to_string());
                }
                row.into_any_element()
            })
    }
}
