use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use gpui::{
    ClipboardItem, Context, ElementId, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Styled, Window, canvas, div, px,
};

use crate::ui::theme::{self, c, ca};

const HORIZ_PAD_PX: f32 = 8.0;
const MONO_CHAR_PX: f32 = 6.35;
const UI_CHAR_PX: f32 = 5.95;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextInputOutcome {
    Ignored,
    Changed,
    Submit,
    Cancel,
}

#[derive(Default)]
struct MeasuredInputBox {
    origin_x_bits: AtomicU32,
    width_bits: AtomicU32,
    scroll_chars: AtomicU32,
}

impl MeasuredInputBox {
    fn store_bounds(&self, origin_x: f32, width: f32) {
        self.origin_x_bits
            .store(origin_x.to_bits(), Ordering::Relaxed);
        self.width_bits.store(width.to_bits(), Ordering::Relaxed);
    }

    fn origin_x(&self) -> f32 {
        f32::from_bits(self.origin_x_bits.load(Ordering::Relaxed))
    }

    fn width(&self) -> f32 {
        f32::from_bits(self.width_bits.load(Ordering::Relaxed))
    }

    fn scroll_chars(&self) -> usize {
        self.scroll_chars.load(Ordering::Relaxed) as usize
    }

    fn set_scroll_chars(&self, v: usize) {
        self.scroll_chars.store(v as u32, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub struct TextInputState {
    pub value: String,
    pub cursor: usize,
    pub selection_anchor: Option<usize>,
    pub placeholder: String,
    pub monospace: bool,
    pub focus: FocusHandle,
    measured: Arc<MeasuredInputBox>,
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
            measured: Arc::new(MeasuredInputBox::default()),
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
        self.measured.set_scroll_chars(0);
    }

    /// Position the caret from a window-space mouse click `x` coordinate using the
    /// last measured box bounds and active horizontal scroll window.
    #[allow(dead_code)]
    pub fn set_cursor_from_click_x(&mut self, click_x: f32, extend_selection: bool) {
        let width = self.measured.width();
        if width <= 1.0 {
            if !extend_selection {
                self.selection_anchor = None;
            }
            self.cursor = self.value.len();
            return;
        }
        let rel_x = (click_x - self.measured.origin_x() - HORIZ_PAD_PX).max(0.0);
        let char_px = if self.monospace {
            MONO_CHAR_PX
        } else {
            UI_CHAR_PX
        };
        let vis_idx = (rel_x / char_px).round() as usize;
        let target_char = self.measured.scroll_chars().saturating_add(vis_idx);
        let byte_pos = self
            .value
            .char_indices()
            .nth(target_char)
            .map(|(b, _)| b)
            .unwrap_or(self.value.len());

        if extend_selection {
            if self.selection_anchor.is_none() {
                self.selection_anchor = Some(self.clamp_pos(self.cursor));
            }
        } else {
            self.selection_anchor = None;
        }
        self.cursor = byte_pos;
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

    fn is_word_char(ch: char) -> bool {
        ch.is_ascii_alphanumeric() || ch == '_' || (!ch.is_ascii() && ch.is_alphanumeric())
    }

    fn prev_word_boundary(&self, pos: usize) -> usize {
        let prefix = &self.value[..self.clamp_pos(pos)];
        let mut iter = prefix.char_indices().rev().peekable();
        // 1. Consume trailing whitespace
        while let Some(&(_, ch)) = iter.peek() {
            if ch.is_whitespace() {
                iter.next();
            } else {
                break;
            }
        }
        let Some(&(last_idx, first_ch)) = iter.peek() else {
            return 0;
        };
        let want_word = Self::is_word_char(first_ch);
        let mut start = last_idx;
        while let Some(&(idx, ch)) = iter.peek() {
            if !ch.is_whitespace() && Self::is_word_char(ch) == want_word {
                start = idx;
                iter.next();
            } else {
                break;
            }
        }
        start
    }

    fn next_word_boundary(&self, pos: usize) -> usize {
        let base = self.clamp_pos(pos);
        let suffix = &self.value[base..];
        let mut iter = suffix.char_indices().peekable();
        // 1. Consume leading whitespace
        while let Some(&(_, ch)) = iter.peek() {
            if ch.is_whitespace() {
                iter.next();
            } else {
                break;
            }
        }
        let Some(&(_, first_ch)) = iter.peek() else {
            return self.value.len();
        };
        let want_word = Self::is_word_char(first_ch);
        while let Some(&(_, ch)) = iter.peek() {
            if !ch.is_whitespace() && Self::is_word_char(ch) == want_word {
                iter.next();
            } else {
                break;
            }
        }
        iter.peek()
            .map(|&(rel, _)| base + rel)
            .unwrap_or(self.value.len())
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
                "u" | "U" => {
                    if !self.value.is_empty() {
                        self.clear();
                        return TextInputOutcome::Changed;
                    }
                    return TextInputOutcome::Ignored;
                }
                "backspace" => {
                    if self.delete_selection() {
                        return TextInputOutcome::Changed;
                    }
                    if self.cursor > 0 {
                        let prev = self.prev_word_boundary(self.cursor);
                        self.value.drain(prev..self.cursor);
                        self.cursor = prev;
                        return TextInputOutcome::Changed;
                    }
                    return TextInputOutcome::Ignored;
                }
                "delete" => {
                    if self.delete_selection() {
                        return TextInputOutcome::Changed;
                    }
                    if self.cursor < self.value.len() {
                        let next = self.next_word_boundary(self.cursor);
                        self.value.drain(self.cursor..next);
                        return TextInputOutcome::Changed;
                    }
                    return TextInputOutcome::Ignored;
                }
                "left" => {
                    if ks.modifiers.shift {
                        if self.selection_anchor.is_none() {
                            self.selection_anchor = Some(self.cursor);
                        }
                    } else {
                        self.selection_anchor = None;
                    }
                    self.cursor = self.prev_word_boundary(self.cursor);
                    return TextInputOutcome::Ignored;
                }
                "right" => {
                    if ks.modifiers.shift {
                        if self.selection_anchor.is_none() {
                            self.selection_anchor = Some(self.cursor);
                        }
                    } else {
                        self.selection_anchor = None;
                    }
                    self.cursor = self.next_word_boundary(self.cursor);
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

    /// Computes horizontal visible char offset `[start_byte..]` so the active caret stays visible.
    fn compute_scroll_start_byte(&self, cursor_byte: usize, is_focused: bool) -> usize {
        let width = self.measured.width();
        let inner_w = (width - HORIZ_PAD_PX * 2.0 - 4.0).max(0.0);
        if inner_w < 16.0 || self.value.is_empty() {
            self.measured.set_scroll_chars(0);
            return 0;
        }
        let char_px = if self.monospace {
            MONO_CHAR_PX
        } else {
            UI_CHAR_PX
        };
        let cap_chars = ((inner_w / char_px).floor() as usize).max(4);
        let total_chars = self.value.chars().count();
        if total_chars <= cap_chars {
            self.measured.set_scroll_chars(0);
            return 0;
        }
        if !is_focused {
            self.measured.set_scroll_chars(0);
            return 0;
        }

        let cursor_char = self.value[..cursor_byte].chars().count();
        let mut start_char = self.measured.scroll_chars().min(total_chars.saturating_sub(cap_chars));
        if cursor_char < start_char {
            start_char = cursor_char;
        } else if cursor_char > start_char + cap_chars {
            start_char = cursor_char.saturating_sub(cap_chars);
        }
        self.measured.set_scroll_chars(start_char);
        self.value
            .char_indices()
            .nth(start_char)
            .map(|(b, _)| b)
            .unwrap_or(self.value.len())
    }

    pub fn render<V: 'static>(
        &self,
        id: impl Into<ElementId>,
        window: &Window,
        cx: &mut Context<V>,
        on_focus_click: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
    ) -> impl IntoElement {
        self.render_inner(id, None, window, cx, on_focus_click, None)
    }

    /// Renders the input with a contextual placeholder override (e.g. arch-aware AOB example)
    /// without mutating `self.placeholder` every frame.
    #[allow(dead_code)]
    pub fn render_with_placeholder<V: 'static>(
        &self,
        id: impl Into<ElementId>,
        placeholder_override: impl Into<String>,
        window: &Window,
        cx: &mut Context<V>,
        on_focus_click: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
    ) -> impl IntoElement {
        self.render_inner(
            id,
            Some(placeholder_override.into()),
            window,
            cx,
            on_focus_click,
            None,
        )
    }

    /// Renders with an optional click-caret positioning callback receiving `(click_x, shift_held)`.
    pub fn render_interactive<V: 'static>(
        &self,
        id: impl Into<ElementId>,
        placeholder_override: Option<String>,
        window: &Window,
        cx: &mut Context<V>,
        on_click_pos: impl Fn(&mut V, f32, bool, &mut Window, &mut Context<V>) + 'static,
    ) -> impl IntoElement {
        self.render_inner(
            id,
            placeholder_override,
            window,
            cx,
            |_, _, _| {},
            Some(Box::new(on_click_pos)),
        )
    }

    #[allow(clippy::type_complexity)]
    fn render_inner<V: 'static>(
        &self,
        id: impl Into<ElementId>,
        placeholder_override: Option<String>,
        window: &Window,
        cx: &mut Context<V>,
        on_focus_click: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
        on_click_pos: Option<Box<dyn Fn(&mut V, f32, bool, &mut Window, &mut Context<V>)>>,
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
        let placeholder_text = placeholder_override.unwrap_or_else(|| self.placeholder.clone());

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

        let scroll_byte = self.compute_scroll_start_byte(cursor, is_focused);
        let measured_paint = self.measured.clone();
        let width_px = self.measured.width();
        let max_placeholder_chars = if width_px > 28.0 {
            (((width_px - HORIZ_PAD_PX * 2.0)
                / if self.monospace { MONO_CHAR_PX } else { UI_CHAR_PX })
                .floor() as usize)
                .max(6)
        } else {
            96
        };
        let placeholder_display = theme::truncate_ellipsis(&placeholder_text, max_placeholder_chars);

        div()
            .id(id)
            .relative()
            .track_focus(&self.focus)
            .flex()
            .items_center()
            .h(px(24.0))
            .px(px(HORIZ_PAD_PX))
            .bg(c(t.bg_base))
            .border_1()
            .border_color(border_col)
            .rounded(px(theme::RADIUS_CONTROL))
            .font_family(font)
            .text_size(px(11.0))
            .overflow_x_hidden()
            .cursor_text()
            .hover(move |s| {
                if is_focused {
                    s
                } else {
                    s.border_color(ca(t.text_muted, 0x99))
                }
            })
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                    if let Some(ref cb) = on_click_pos {
                        let x: f32 = ev.position.x.into();
                        cb(this, x, ev.modifiers.shift, window, cx);
                    } else {
                        on_focus_click(this, window, cx);
                    }
                }),
            )
            // Zero-cost bounds recorder for caret click placement & horizontal scroll-to-caret
            .child(
                div()
                    .absolute()
                    .inset_0()
                    .child(
                        canvas(
                            |_bounds, _window, _cx| (),
                            move |bounds, _state, _window, _cx| {
                                let ox: f32 = bounds.origin.x.into();
                                let w: f32 = bounds.size.width.into();
                                measured_paint.store_bounds(ox, w);
                            },
                        )
                        .size_full(),
                    ),
            )
            .child(if self.value.is_empty() && !is_focused {
                div()
                    .relative()
                    .whitespace_nowrap()
                    .text_color(c(t.text_muted))
                    .child(placeholder_display)
                    .into_any_element()
            } else if self.value.is_empty() && is_focused {
                div()
                    .relative()
                    .flex()
                    .items_center()
                    .whitespace_nowrap()
                    .child(div().w(px(1.5)).h(px(13.0)).bg(c(t.accent)).mr(px(2.0)))
                    .child(
                        div()
                            .text_color(c(t.text_muted))
                            .child(placeholder_display),
                    )
                    .into_any_element()
            } else if let Some((s, e)) = sel {
                let vis = &self.value[scroll_byte..];
                let vs = s.saturating_sub(scroll_byte).min(vis.len());
                let ve = e.saturating_sub(scroll_byte).min(vis.len());
                let pre = &vis[..vs];
                let mid = &vis[vs..ve];
                let post = &vis[ve..];
                let mut row = div()
                    .relative()
                    .flex()
                    .items_center()
                    .whitespace_nowrap()
                    .text_color(c(t.text_primary));
                if !pre.is_empty() {
                    row = row.child(pre.to_string());
                }
                if !mid.is_empty() {
                    row = row.child(
                        div()
                            .bg(ca(t.accent, 0x4A))
                            .text_color(c(t.text_primary))
                            .child(mid.to_string()),
                    );
                }
                if !post.is_empty() {
                    row = row.child(post.to_string());
                }
                row.into_any_element()
            } else {
                let vis = &self.value[scroll_byte..];
                let vc = cursor.saturating_sub(scroll_byte).min(vis.len());
                let (before, after) = vis.split_at(vc);
                let mut row = div()
                    .relative()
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
