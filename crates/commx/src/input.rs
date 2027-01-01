//! The line you type on: a cursor, history, several lines, and completion.

use crate::text::width;
use commx_core::text::clean_text;
use std::collections::HashMap;

/// Things typed per room that Up brings back.
const KEEP: usize = 50;

#[derive(Default)]
pub struct Input {
    /// The room this is being typed in; empty for home.
    room: String,
    /// What was being typed in the other rooms, and where the cursor was.
    drafts: HashMap<String, (String, usize)>,
    text: String,
    /// Byte position in `text`, always on a character boundary.
    cur: usize,
    /// By room id, so a room's history is forgotten along with the room.
    history: HashMap<String, Vec<String>>,
    /// Which history entry is showing, and what was typed before.
    at: Option<(usize, String)>,
}

impl Input {
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    pub fn cursor(&self) -> usize {
        self.cur
    }

    /// Go on in another room. What's typed stays with the room it was typed
    /// in.
    pub fn switch(&mut self, room: &str) {
        if self.room == room {
            return;
        }
        let (text, cur) = self.drafts.remove(room).unwrap_or_default();
        let old = (std::mem::replace(&mut self.text, text), self.cur);
        let left = std::mem::replace(&mut self.room, room.to_string());
        if !old.0.is_empty() {
            self.drafts.insert(left, old);
        }
        self.cur = cur;
        self.at = None;
    }

    pub fn clear(&mut self) {
        self.set(String::new());
    }

    pub fn set(&mut self, s: String) {
        self.cur = s.len();
        self.text = s;
        self.at = None;
    }

    pub fn insert(&mut self, s: &str) {
        self.text.insert_str(self.cur, s);
        self.cur += s.len();
    }

    /// Where the cursor lands one step left. Characters without width (accents,
    /// emoji parts) go along with the one before them.
    fn before(&self) -> usize {
        let mut at = self.cur;
        for (i, c) in self.text[..self.cur].char_indices().rev() {
            at = i;
            if width(c) > 0 || c == '\n' {
                break;
            }
        }
        at
    }

    fn after(&self) -> usize {
        let mut it = self.text[self.cur..].char_indices().skip(1);
        it.find(|(_, c)| width(*c) > 0 || *c == '\n').map_or(self.text.len(), |(i, _)| self.cur + i)
    }

    fn word_before(&self) -> usize {
        let head = self.text[..self.cur].trim_end();
        head.char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map_or(0, |(i, c)| i + c.len_utf8())
    }

    fn word_after(&self) -> usize {
        let tail = &self.text[self.cur..];
        let start = tail.len() - tail.trim_start().len();
        tail[start..].find(char::is_whitespace).map_or(self.text.len(), |i| self.cur + start + i)
    }

    fn cut(&mut self, from: usize, to: usize) {
        self.text.replace_range(from..to, "");
        self.cur = from;
    }

    pub fn backspace(&mut self) {
        self.cut(self.before(), self.cur);
    }

    pub fn delete(&mut self) {
        self.cut(self.cur, self.after());
    }

    pub fn delete_word(&mut self) {
        self.cut(self.word_before(), self.cur);
    }

    pub fn delete_to_start(&mut self) {
        let from = self.text[..self.cur].rfind('\n').map_or(0, |i| i + 1);
        self.cut(from, self.cur);
    }

    pub fn delete_to_end(&mut self) {
        let to = self.text[self.cur..].find('\n').map_or(self.text.len(), |i| self.cur + i);
        self.cut(self.cur, to);
    }

    pub fn left(&mut self) {
        self.cur = self.before();
    }

    pub fn right(&mut self) {
        self.cur = self.after();
    }

    pub fn word_left(&mut self) {
        self.cur = self.word_before();
    }

    pub fn word_right(&mut self) {
        self.cur = self.word_after();
    }

    pub fn home(&mut self) {
        self.cur = self.text[..self.cur].rfind('\n').map_or(0, |i| i + 1);
    }

    pub fn end(&mut self) {
        self.cur = self.text[self.cur..].find('\n').map_or(self.text.len(), |i| self.cur + i);
    }

    /// Up: the previous line if there is one, else older history.
    pub fn up(&mut self, room: &str) {
        let start = self.text[..self.cur].rfind('\n');
        if let Some(nl) = start {
            let col = self.text[nl + 1..self.cur].chars().count();
            let from = self.text[..nl].rfind('\n').map_or(0, |i| i + 1);
            self.cur = nth_char(&self.text, from, nl, col);
            return;
        }
        let Some(list) = self.history.get(room) else { return };
        let i = self.at.as_ref().map_or(list.len(), |(i, _)| *i);
        let Some(older) = i.checked_sub(1).and_then(|i| list.get(i)).cloned() else { return };
        let draft = self.at.take().map_or_else(|| self.text.clone(), |(_, d)| d);
        self.set(older);
        self.at = Some((i - 1, draft));
    }

    pub fn down(&mut self, room: &str) {
        if let Some(nl) = self.text[self.cur..].find('\n').map(|i| self.cur + i) {
            let from = self.text[..self.cur].rfind('\n').map_or(0, |i| i + 1);
            let col = self.text[from..self.cur].chars().count();
            let to = self.text[nl + 1..].find('\n').map_or(self.text.len(), |i| nl + 1 + i);
            self.cur = nth_char(&self.text, nl + 1, to, col);
            return;
        }
        let Some((i, draft)) = self.at.take() else { return };
        match self.history.get(room).and_then(|l| l.get(i + 1)).cloned() {
            Some(newer) => {
                self.set(newer);
                self.at = Some((i + 1, draft));
            }
            None => self.set(draft),
        }
    }

    /// Enter: hand over the text and start afresh.
    pub fn take(&mut self) -> String {
        self.cur = 0;
        self.at = None;
        std::mem::take(&mut self.text)
    }

    /// Never called for passphrases or invite codes.
    pub fn remember(&mut self, room: &str, text: &str) {
        let list = self.history.entry(room.to_string()).or_default();
        if list.last().map(String::as_str) != Some(text) {
            list.push(text.to_string());
        }
        if list.len() > KEEP {
            list.remove(0);
        }
    }

    pub fn forget(&mut self, room: &str) {
        self.history.remove(room);
        self.drafts.remove(room);
        self.at = None;
    }

    /// A message of ours is gone, or says something else now: Up doesn't bring
    /// it back.
    pub fn forget_message(&mut self, room: &str, text: &str) {
        // As it was shown, and perhaps with a command in front.
        let said = |typed: &str| {
            let typed = clean_text(typed);
            let before = typed.trim().strip_suffix(text.trim());
            before.is_some_and(|b| {
                b.is_empty() || b.starts_with('/') && b.ends_with(char::is_whitespace)
            })
        };
        if let Some(list) = self.history.get_mut(room) {
            list.retain(|t| !said(t));
        }
        if self.room == room {
            if let Some((_, draft)) = self.at.take().filter(|_| said(&self.text)) {
                self.set(draft);
            }
        }
    }

    /// We may have missed that messages went.
    pub fn forget_history(&mut self) {
        self.history.clear();
        self.at = None;
    }

    /// Complete the word before the cursor from `options` (whole words).
    /// Returns the choices when there's more than one.
    pub fn complete(&mut self, from: usize, options: Vec<String>) -> Vec<String> {
        let typed = self.text[from..self.cur].to_string();
        let common = options.iter().skip(1).fold(options.first().cloned(), |a, b| {
            a.map(|a| {
                a.chars().zip(b.chars()).take_while(|(x, y)| x == y).map(|(x, _)| x).collect()
            })
        });
        let Some(mut new) = common else { return options };
        // Case differs or nothing to add: keep what was typed.
        if options.len() > 1 && new.chars().count() <= typed.chars().count() {
            return options;
        }
        if options.len() == 1 && !new.ends_with(std::path::is_separator) {
            new.push(' ');
        }
        self.cut(from, self.cur);
        self.insert(&new);
        if options.len() > 1 {
            options
        } else {
            Vec::new()
        }
    }
}

fn nth_char(s: &str, from: usize, to: usize, n: usize) -> usize {
    s[from..to].char_indices().nth(n).map_or(to, |(i, _)| from + i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(s: &str) -> Input {
        let mut i = Input::default();
        i.insert(s);
        i
    }

    #[test]
    fn edits_in_the_middle_and_by_word() {
        let mut i = typed("hello big world");
        i.word_left();
        i.delete_word();
        assert_eq!((i.text(), i.cursor()), ("hello world", 6));
        i.insert("å");
        i.backspace();
        i.delete();
        assert_eq!(i.text(), "hello orld");
        i.home();
        i.word_right();
        assert_eq!(i.cursor(), 5);
        i.delete_to_end();
        assert_eq!(i.text(), "hello");
        i.right();
        i.left();
        i.delete_to_start();
        assert_eq!(i.text(), "o");
    }

    #[test]
    fn up_forgets_messages_that_are_gone() {
        let mut i = Input::default();
        for t in ["hello", "/ttl 1s my\tsecret", "my secret", "not my secret", "/who"] {
            i.remember("", t);
        }
        i.insert("draft");
        for _ in 0..3 {
            i.up("");
        }
        assert_eq!(i.text(), "my secret");
        i.forget_message("", &clean_text("my secret"));
        assert_eq!(i.text(), "draft", "also when it was already back");
        i.forget_message("", &clean_text("my\tsecret"));
        let mut left = Vec::new();
        for _ in 0..3 {
            i.up("");
            left.push(i.text().to_string());
        }
        assert_eq!(left, ["/who", "not my secret", "hello"]);
    }

    #[test]
    fn steps_over_emoji_made_of_parts() {
        let mut i = typed("a👍🏽e\u{301}");
        i.left();
        assert_eq!(i.cursor(), "a👍🏽".len(), "accent goes with its letter");
        i.end();
        i.backspace();
        assert_eq!(i.text(), "a👍🏽");
        for _ in 0..5 {
            i.backspace();
            i.left();
            i.right();
            i.delete();
        }
        assert!(i.is_empty());
    }

    #[test]
    fn history_is_per_room_and_keeps_the_draft() {
        let mut i = Input::default();
        i.remember("a", "one");
        i.remember("a", "two");
        i.remember("b", "secret");
        i.insert("draft");
        i.up("a");
        assert_eq!(i.text(), "two");
        i.up("a");
        i.up("a");
        assert_eq!(i.text(), "one");
        i.down("a");
        i.down("a");
        assert_eq!(i.text(), "draft");
        i.forget("b");
        i.clear();
        i.up("b");
        assert!(i.is_empty());
    }

    #[test]
    fn up_and_down_move_between_lines_first() {
        let mut i = typed("first\nse\nthird");
        i.up("");
        assert_eq!(i.cursor(), "first\nse".len());
        i.up("");
        assert_eq!(i.cursor(), 2);
        i.down("");
        i.down("");
        assert_eq!(i.cursor(), "first\nse\nth".len());
    }

    #[test]
    fn completes_to_the_common_part_then_lists() {
        let opts = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut i = typed("/al");
        assert!(i.complete(0, opts(&["/alias"])).is_empty());
        assert_eq!(i.text(), "/alias ");
        let mut i = typed("/m");
        assert_eq!(i.complete(0, opts(&["/mute", "/mic"])).len(), 2);
        assert_eq!(i.text(), "/m");
        let mut i = typed("/send /tm");
        i.complete(6, opts(&["/tmp/"]));
        assert_eq!(i.text(), "/send /tmp/");
        assert!(typed("x").complete(0, Vec::new()).is_empty());
    }
}
