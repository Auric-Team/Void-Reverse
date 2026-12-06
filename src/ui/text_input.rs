use gpui::{
    ClipboardItem, Context, ElementId, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Styled, Window, div, px,
};

use crate::ui::theme::{self, c, ca};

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
    pub selection_anchor: Option<usize>,
    pub placeholder: String,
    pub monospace: bool,
    pub focus: FocusHandle,
}

impl TextInputState {
    pub fn new(placeholder: impl Into<String>, monospace: bool, focus: FocusHandle) -> Self {
        Self {
            value: String::new(),
            cursor: 0,
            selection_anchor: None,
            placeholder: placeholder.into(),
            monospace,
            focus,
        }
    }

    pub fn set_value(&mut self, value: impl Into<String>) {
        self.value = value.into();
        self.cursor = self.value.len();
        self.selection_anchor = None;
    }

    pub fn select_all(&mut self) {
        if !self.value.is_empty() {
            self.selection_anchor = Some(0);
            self.cursor = self.value.len();
        }
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
        self.selection_anchor = None;
    }

    fn clamp_pos(&self, mut pos: usize) -> usize {
        if pos > self.value.len() {
            pos = self.value.len();
        }
        while pos > 0 && !self.value.is_char_boundary(pos) {
            pos -= 1;
        }
        pos
    }

    fn clamp_cursor(&mut self) {
        self.cursor = self.clamp_pos(self.cursor);
        if let Some(anc) = self.selection_anchor {
            let clamped = self.clamp_pos(anc);
            self.selection_anchor = (clamped != self.cursor).then_some(clamped);
        }
    }

    fn selection_range(&self) -> Option<(usize, usize)> {
        let anc = self.selection_anchor?;
        if anc == self.cursor {
            None
        } else if anc < self.cursor {
            Some((anc, self.cursor))
        } else {
            Some((self.cursor, anc))
        }
    }

    fn delete_selection(&mut self) -> bool {
        if let Some((start, end)) = self.selection_range() {
            self.value.drain(start..end);
            self.cursor = start;
            self.selection_anchor = None;
            return true;
        }
        false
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
                            self.delete_selection();
                            self.value.insert_str(self.cursor, &clean);
                            self.cursor += clean.len();
                            return TextInputOutcome::Changed;
                        }
                    }
                    return TextInputOutcome::Ignored;
                }
                "c" | "C" => {
                    let clip = if let Some((s, e)) = self.selection_range() {
                        self.value[s..e].to_string()
                    } else {
                        self.value.clone()
                    };
                    if !clip.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(clip));
                    }
                    return TextInputOutcome::Ignored;
                }
                "x" | "X" => {
                    let clip = if let Some((s, e)) = self.selection_range() {
                        let out = self.value[s..e].to_string();
                        self.delete_selection();
                        Some(out)
                    } else if !self.value.is_empty() {
                        let out = self.value.clone();
                        self.clear();
                        Some(out)
                    } else {
                        None
                    };
                    if let Some(text) = clip {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        return TextInputOutcome::Changed;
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
                    self.select_all();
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
                if self.delete_selection() {
                    return TextInputOutcome::Changed;
                }
                if self.cursor > 0 {
                    let prev = self.prev_char_boundary(self.cursor);
                    self.value.drain(prev..self.cursor);
                    self.cursor = prev;
                    return TextInputOutcome::Changed;
                }
                TextInputOutcome::Ignored
            }
            "delete" => {
                if self.delete_selection() {
                    return TextInputOutcome::Changed;
                }
                if self.cursor < self.value.len() {
                    let next = self.next_char_boundary(self.cursor);
                    self.value.drain(self.cursor..next);
                    return TextInputOutcome::Changed;
                }
                TextInputOutcome::Ignored
            }
            "left" => {
                if ks.modifiers.shift {
                    if self.selection_anchor.is_none() {
                        self.selection_anchor = Some(self.cursor);
                    }
                    self.cursor = self.prev_char_boundary(self.cursor);
                } else if let Some((s, _)) = self.selection_range() {
                    self.cursor = s;
                    self.selection_anchor = None;
                } else {
                    self.cursor = self.prev_char_boundary(self.cursor);
                }
                TextInputOutcome::Ignored
            }
            "right" => {
                if ks.modifiers.shift {
                    if self.selection_anchor.is_none() {
                        self.selection_anchor = Some(self.cursor);
                    }
                    self.cursor = self.next_char_boundary(self.cursor);
                } else if let Some((_, e)) = self.selection_range() {
                    self.cursor = e;
                    self.selection_anchor = None;
                } else {
                    self.cursor = self.next_char_boundary(self.cursor);
                }
                TextInputOutcome::Ignored
            }
            "home" => {
                if ks.modifiers.shift {
                    if self.selection_anchor.is_none() {
                        self.selection_anchor = Some(self.cursor);
                    }
                } else {
                    self.selection_anchor = None;
                }
                self.cursor = 0;
                TextInputOutcome::Ignored
            }
            "end" => {
                if ks.modifiers.shift {
                    if self.selection_anchor.is_none() {
                        self.selection_anchor = Some(self.cursor);
                    }
                } else {
                    self.selection_anchor = None;
                }
                self.cursor = self.value.len();
                TextInputOutcome::Ignored
            }
            "space" => {
                self.delete_selection();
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
                        self.delete_selection();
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
        let t = theme::p();
        let is_focused = self.focus.is_focused(window);
        let border_col = if is_focused {
            c(t.border_active)
        } else {
            c(t.border)
        };
        let font = if self.monospace {
            theme::FONT_MONO
        } else {
            theme::FONT_UI
        };

        let cursor = self.clamp_pos(self.cursor);
        let sel = self.selection_anchor.and_then(|anc| {
            let a = self.clamp_pos(anc);
            if a == cursor {
                None
            } else if a < cursor {
                Some((a, cursor))
            } else {
                Some((cursor, a))
            }
        });

        div()
            .id(id)
            .track_focus(&self.focus)
            .flex()
            .items_center()
            .h(px(24.0))
            .px(px(7.0))
            .bg(c(t.bg_base))
            .border_1()
            .border_color(border_col)
            .rounded(px(2.0))
            .font_family(font)
            .text_size(px(11.5))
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
                    .whitespace_nowrap()
                    .text_color(c(t.text_muted))
                    .child(self.placeholder.clone())
                    .into_any_element()
            } else if self.value.is_empty() && is_focused {
                div()
                    .flex()
                    .items_center()
                    .whitespace_nowrap()
                    .child(div().w(px(1.5)).h(px(13.0)).bg(c(t.accent)).mr(px(2.0)))
                    .child(
                        div()
                            .text_color(c(t.text_muted))
                            .child(self.placeholder.clone()),
                    )
                    .into_any_element()
            } else if let Some((s, e)) = sel {
                let pre = &self.value[..s];
                let mid = &self.value[s..e];
                let post = &self.value[e..];
                let mut row = div()
                    .flex()
                    .items_center()
                    .whitespace_nowrap()
                    .text_color(c(t.text_primary));
                if !pre.is_empty() {
                    row = row.child(pre.to_string());
                }
                row = row.child(
                    div()
                        .bg(ca(t.accent, 0x45))
                        .text_color(c(t.text_primary))
                        .child(mid.to_string()),
                );
                if !post.is_empty() {
                    row = row.child(post.to_string());
                }
                row.into_any_element()
            } else {
                let (before, after) = self.value.split_at(cursor);
                let mut row = div()
                    .flex()
                    .items_center()
                    .whitespace_nowrap()
                    .text_color(c(t.text_primary));
                if !before.is_empty() {
                    row = row.child(before.to_string());
                }
                if is_focused {
                    row = row.child(div().w(px(1.5)).h(px(13.0)).bg(c(t.accent)));
                }
                if !after.is_empty() {
                    row = row.child(after.to_string());
                }
                row.into_any_element()
            })
    }
}
