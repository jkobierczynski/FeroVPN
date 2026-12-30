//! A line of text that the user edits.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ferovpn_core::text::clean;
use ratatui::text::Line;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub struct Input {
    /// Wiped after use, because it may be a key.
    text: Zeroizing<String>,
    /// In bytes.
    cursor: usize,
}

impl Default for Input {
    fn default() -> Self {
        // Room for a key, so that no copy stays behind when the text grows.
        Self { text: Zeroizing::new(String::with_capacity(128)), cursor: 0 }
    }
}

impl Input {
    pub fn new(text: &str) -> Self {
        let mut input = Self::default();
        input.insert(text);
        input
    }

    pub fn text(&self) -> &str {
        self.text.trim()
    }

    /// With the spaces around it, which can be a part of a password.
    pub fn exact(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text().is_empty()
    }

    pub fn clear(&mut self) {
        self.text.zeroize();
        self.cursor = 0;
    }

    /// Inserts typed or pasted text, as one line.
    pub fn insert(&mut self, text: &str) {
        let text = Zeroizing::new(clean(text));
        self.text.insert_str(self.cursor, &text);
        self.cursor += text.len();
    }

    /// Returns whether the key meant something here.
    pub fn key(&mut self, key: KeyEvent) -> bool {
        let before = self.text[..self.cursor].chars().next_back().map_or(0, char::len_utf8);
        let after = self.text[self.cursor..].chars().next().map_or(0, char::len_utf8);
        match key.code {
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => self.clear(),
            KeyCode::Char(c)
                if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.insert(c.encode_utf8(&mut [0; 4]));
            }
            KeyCode::Backspace if before > 0 => {
                self.cursor -= before;
                self.text.remove(self.cursor);
            }
            KeyCode::Delete if after > 0 => drop(self.text.remove(self.cursor)),
            KeyCode::Left => self.cursor -= before,
            KeyCode::Right => self.cursor += after,
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            _ => return false,
        }
        true
    }

    /// What fits in `width` columns, and the column of the cursor.
    pub fn visible(&self, width: u16, masked: bool) -> (String, u16) {
        let show = |text: &str| {
            if masked { "*".repeat(text.chars().count()) } else { text.to_owned() }
        };
        let columns = |text: &str| Line::raw(text).width();
        let mut before = show(&self.text[..self.cursor]);
        while columns(&before) >= usize::from(width.max(1)) {
            before.remove(0);
        }
        let column = columns(&before) as u16;
        (before + &show(&self.text[self.cursor..]), column)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(input: &mut Input, codes: &[KeyCode]) {
        for code in codes {
            input.key(KeyEvent::from(*code));
        }
    }

    #[test]
    fn editing_in_the_middle() {
        use KeyCode::{Backspace, Char, Delete, End, Home, Left};
        let mut input = Input::new("aé漢");
        press(&mut input, &[Left, Backspace, Char('x')]);
        assert_eq!(input.text(), "ax漢");
        press(&mut input, &[Home, Delete, Backspace, End, Char('!')]);
        assert_eq!(input.text(), "x漢!");
        input.key(KeyEvent::new(Char('u'), KeyModifiers::CONTROL));
        assert_eq!(input.text(), "");
    }

    #[test]
    fn the_cursor_stays_visible() {
        let input = Input::new("0123456789");
        assert_eq!(input.visible(5, false), ("6789".into(), 4));
        assert_eq!(input.visible(20, true), ("**********".into(), 10));
        assert_eq!(Input::new("漢漢漢").visible(5, false), ("漢漢".into(), 4));
    }

    #[test]
    fn pasted_text_is_one_clean_line() {
        assert_eq!(Input::new(" key=\u{1b}[31m\n").text(), "key=");
    }
}
