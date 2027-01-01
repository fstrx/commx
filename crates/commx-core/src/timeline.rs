//! A room's scrollback and what may happen to it after a line is shown:
//! replies, reactions, edits, deletes, and messages that run out of time.
//!
//! No I/O and no clock of its own, so the daemon and the browser client share
//! the rules: members must agree on what a message block means.

use std::collections::{BTreeMap, HashSet};

use crate::chain::{ChatPlain, MAX_EMOJI_LEN};
use crate::ipc::ChatLine;
use crate::secmem::SealedLog;
use crate::text::clean_text;

/// Lines kept per room.
pub const MAX_LINES: usize = 500;
/// A message whose author's clock is this far from ours gets our own time.
const CLOCK_SLACK_MIN: u64 = 10;
/// Different emoji a member may put on one message.
const MAX_REACTIONS_EACH: usize = 3;
/// Characters of the original shown above a reply.
const QUOTE_CHARS: usize = 60;

/// What it takes to change a line after the fact.
struct Meta {
    author: [u8; 32],
    /// The line it answers, or 0.
    answers: u64,
    reactions: Vec<([u8; 32], String)>,
}

/// Something to show.
#[derive(Debug, Clone)]
pub enum Change {
    New(ChatLine),
    /// Replaces the line with the same id.
    Edited(ChatLine),
    Gone(u64),
}

/// Who wrote a message block, and when.
pub struct Origin {
    pub author: [u8; 32],
    pub name: String,
    pub mine: bool,
    /// The block's `seq`.
    pub seq: u64,
    pub ts_min: u64,
}

/// `now` in both the forms we need.
#[derive(Clone, Copy)]
pub struct Now {
    /// Any clock that only goes forward.
    pub mono_ms: u64,
    pub minute: u64,
}

pub struct Timeline {
    /// Encrypted in RAM; dropped (key wiped) with the room.
    log: SealedLog,
    meta: BTreeMap<u64, Meta>,
    expiring: Vec<(u64, u64)>,
    clock_warned: HashSet<[u8; 32]>,
}

impl Default for Timeline {
    fn default() -> Self {
        Self {
            log: SealedLog::new(MAX_LINES),
            meta: BTreeMap::new(),
            expiring: Vec::new(),
            clock_warned: HashSet::new(),
        }
    }
}

/// What a reply shows once the original is gone: who, but not what.
fn quote_gone(quote: &str) -> String {
    format!("{}: …", quote.split_once(": ").map_or("", |(who, _)| who))
}

fn quote(l: &ChatLine) -> String {
    let first = l.text.lines().next().unwrap_or("");
    let mut q: String = first.chars().take(QUOTE_CHARS).collect();
    if q.len() < l.text.len() {
        q.push('…');
    }
    format!("{}: {q}", l.from)
}

/// `["👍 2", "🎉"]`, in the order they first appeared.
fn tally(reactions: &[([u8; 32], String)]) -> Vec<String> {
    let mut out: Vec<(&str, u32)> = Vec::new();
    for (_, e) in reactions {
        match out.iter_mut().find(|(x, _)| x == e) {
            Some((_, n)) => *n += 1,
            None => out.push((e, 1)),
        }
    }
    out.into_iter().map(|(e, n)| if n > 1 { format!("{e} {n}") } else { e.to_string() }).collect()
}

/// Something short enough to be a reaction.
pub fn valid_emoji(e: &str) -> bool {
    !e.is_empty()
        && e.len() <= MAX_EMOJI_LEN
        && clean_text(e) == e
        && !e.contains(char::is_whitespace)
        && e.chars().count() <= 10
}

impl Timeline {
    /// Keep a line that's already been shown (or is about to be).
    pub fn push(&mut self, line: &ChatLine) {
        self.log.push_as(line.id, line.system, line);
    }

    pub fn all(&self) -> Vec<ChatLine> {
        self.log.all()
    }

    pub fn author_of(&self, id: u64) -> Option<[u8; 32]> {
        self.meta.get(&id).map(|m| m.author)
    }

    /// Members whose clock is way off.
    pub fn odd_clocks(&self) -> usize {
        self.clock_warned.len()
    }

    /// A message block that's part of the chain. `room_ttl`: the room's own
    /// timer. Lines are stored; the caller shows the changes.
    pub fn apply(
        &mut self,
        o: Origin,
        msg: ChatPlain,
        room_ttl: Option<u32>,
        now: Now,
    ) -> Vec<Change> {
        let mut out = Vec::new();
        match msg {
            ChatPlain::Text { text, reply_to, ttl_secs } => {
                let off_by = now.minute.abs_diff(o.ts_min);
                let off = off_by > CLOCK_SLACK_MIN;
                if off && self.clock_warned.insert(o.author) {
                    let warn = ChatLine::system(format!(
                        "⚠ {}'s clock is off by {off_by} min; showing when their messages arrive",
                        o.name
                    ));
                    self.push(&warn);
                    out.push(Change::New(warn));
                }
                // The room's timer, or the message's own if that's shorter.
                let ttl = match (ttl_secs.filter(|t| *t > 0), room_ttl) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                let mut line = ChatLine::new(o.name, clean_text(&text));
                line.ts_min = if off { now.minute } else { o.ts_min };
                line.mine = o.mine;
                // 0 means "no id".
                line.id = o.seq.saturating_add(1);
                let original = reply_to.and_then(|id| self.log.get::<ChatLine>(id));
                line.reply = original.as_ref().map(quote);
                let answers = original.map_or(0, |l| l.id);
                line.ttl_secs = ttl;
                if let Some(t) = ttl {
                    let at = now.mono_ms.saturating_add(u64::from(t) * 1000);
                    self.expiring.push((at, line.id));
                }
                self.meta
                    .insert(line.id, Meta { author: o.author, answers, reactions: Vec::new() });
                while self.meta.len() > MAX_LINES {
                    self.meta.pop_first();
                }
                self.push(&line);
                out.push(Change::New(line));
            }
            // Actions on lines we don't have (we joined later, they're gone,
            // or they aren't the author's) mean nothing; not an error, since
            // members may honestly differ on what they still hold.
            ChatPlain::React { target, emoji } => {
                let Some(m) = self.meta.get_mut(&target).filter(|_| valid_emoji(&emoji)) else {
                    return out;
                };
                let one = (o.author, emoji);
                if let Some(i) = m.reactions.iter().position(|r| *r == one) {
                    m.reactions.remove(i);
                } else if m.reactions.iter().filter(|(a, _)| *a == o.author).count()
                    < MAX_REACTIONS_EACH
                {
                    m.reactions.push(one);
                }
                let shown = tally(&m.reactions);
                out.extend(self.change(target, |l| l.reactions = shown));
            }
            ChatPlain::Edit { target, text } if self.author_of(target) == Some(o.author) => {
                let edited = self.change(target, |l| {
                    l.text = clean_text(&text);
                    l.edited = true;
                });
                if let Some(Change::Edited(l)) = &edited {
                    let new = quote(l);
                    out.extend(edited);
                    out.extend(self.requote(target, |_| new.clone()));
                }
            }
            ChatPlain::Delete { target } if self.author_of(target) == Some(o.author) => {
                out.extend(self.drop_line(target));
            }
            ChatPlain::Edit { .. } | ChatPlain::Delete { .. } => {}
        }
        out
    }

    fn change(&mut self, id: u64, f: impl FnOnce(&mut ChatLine)) -> Option<Change> {
        let mut line = self.log.get::<ChatLine>(id)?;
        f(&mut line);
        self.log.replace(id, &line);
        Some(Change::Edited(line))
    }

    /// The line, and what answers to it repeat of it.
    fn drop_line(&mut self, id: u64) -> Vec<Change> {
        self.meta.remove(&id);
        let gone = self.log.remove(id).then_some(Change::Gone(id));
        gone.into_iter().chain(self.requote(id, quote_gone)).collect()
    }

    /// Change what the answers to a line show of it.
    fn requote(&mut self, id: u64, f: impl Fn(&str) -> String) -> Vec<Change> {
        let answers: Vec<u64> =
            self.meta.iter().filter(|(_, m)| m.answers == id).map(|(id, _)| *id).collect();
        let one = |l: &mut ChatLine| l.reply = l.reply.as_deref().map(&f);
        answers.into_iter().filter_map(|a| self.change(a, one)).collect()
    }

    /// Remove lines whose time is up.
    pub fn expire(&mut self, mono_ms: u64) -> Vec<Change> {
        let due: Vec<u64> =
            self.expiring.iter().filter(|(at, _)| *at <= mono_ms).map(|(_, id)| *id).collect();
        self.expiring.retain(|(at, _)| *at > mono_ms);
        due.into_iter().flat_map(|id| self.drop_line(id)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Now = Now { mono_ms: 5000, minute: 1000 };

    fn by(who: u8, seq: u64) -> Origin {
        Origin { author: [who; 32], name: format!("m{who}"), mine: false, seq, ts_min: 1000 }
    }

    #[test]
    fn only_authors_change_their_lines() {
        let mut t = Timeline::default();
        t.apply(by(1, 0), ChatPlain::text("hi"), None, NOW);
        let edit = |s: &str| ChatPlain::Edit { target: 1, text: s.into() };
        assert!(t.apply(by(2, 1), edit("no"), None, NOW).is_empty());
        assert!(t.apply(by(2, 2), ChatPlain::Delete { target: 1 }, None, NOW).is_empty());
        let got = t.apply(by(1, 3), edit("yo"), None, NOW);
        assert!(matches!(&got[..], [Change::Edited(l)] if l.text == "yo" && l.edited));
        assert!(t.apply(by(1, 4), ChatPlain::Delete { target: 99 }, None, NOW).is_empty());
        let got = t.apply(by(1, 5), ChatPlain::Delete { target: 1 }, None, NOW);
        assert!(matches!(got[..], [Change::Gone(1)]));
        assert!(t.all().is_empty() && t.apply(by(1, 6), edit("back?"), None, NOW).is_empty());
    }

    #[test]
    fn timers_take_the_shorter_and_fire_once() {
        let mut t = Timeline::default();
        let msg = |ttl| ChatPlain::Text { text: "x".into(), reply_to: None, ttl_secs: ttl };
        t.apply(by(1, 0), msg(Some(100)), Some(2), NOW);
        t.apply(by(1, 1), msg(Some(1)), Some(2), NOW);
        t.apply(by(1, 2), msg(None), None, NOW);
        assert!(matches!(t.expire(6000)[..], [Change::Gone(2)]));
        assert!(matches!(t.expire(7000)[..], [Change::Gone(1)]));
        assert!(t.expire(u64::MAX).is_empty());
        assert_eq!(t.all().len(), 1);
    }

    #[test]
    fn a_wrong_clock_is_mentioned_once_and_not_believed() {
        let mut t = Timeline::default();
        let mut o = by(1, 0);
        o.ts_min = u64::MAX;
        let got = t.apply(o, ChatPlain::text("from the future"), None, NOW);
        assert!(
            matches!(&got[..], [Change::New(w), Change::New(l)] if w.system && l.ts_min == 1000)
        );
        let mut o = by(1, 1);
        o.ts_min = 0;
        assert_eq!(t.apply(o, ChatPlain::text("again"), None, NOW).len(), 1);
    }

    #[test]
    fn reactions_toggle_and_are_counted() {
        let mut t = Timeline::default();
        t.apply(by(1, 0), ChatPlain::text("hi"), None, NOW);
        let mut react = |who, e: &str| {
            let c = t.apply(by(who, 9), ChatPlain::React { target: 1, emoji: e.into() }, None, NOW);
            match &c[..] {
                [Change::Edited(l)] => l.reactions.clone(),
                _ => vec!["none".into()],
            }
        };
        react(1, "👍");
        react(2, "🎉");
        assert_eq!(react(3, "👍"), vec!["👍 2", "🎉"]);
        assert_eq!(react(1, "👍"), vec!["🎉", "👍"]);
        assert_eq!(react(1, "not an emoji at all"), vec!["none"]);
        for e in ["a", "b", "c", "d", "e"] {
            react(9, e);
        }
        assert_eq!(react(2, "🎉").len(), 1 + 3, "three each at most");
        assert!(valid_emoji("👍") && valid_emoji("👩\u{200D}💻") && valid_emoji("+1"));
        assert!(!valid_emoji("") && !valid_emoji("a b") && !valid_emoji("\u{202E}x"));
        assert!(!valid_emoji(&"x".repeat(11)));
    }

    #[test]
    fn a_quote_says_no_more_than_the_original() {
        let text =
            |s: &str, reply_to, ttl_secs| ChatPlain::Text { text: s.into(), reply_to, ttl_secs };
        let quoted = |t: &Timeline| t.all().last().unwrap().reply.clone();
        for deleted in [false, true] {
            let mut t = Timeline::default();
            t.apply(by(1, 0), text("the code is 1234", None, Some(1)), None, NOW);
            t.apply(by(2, 1), text("ok", Some(1), None), None, NOW);
            let fix = ChatPlain::Edit { target: 1, text: "the code is 99".into() };
            let got = t.apply(by(1, 2), fix, None, NOW);
            assert!(
                matches!(&got[..], [Change::Edited(a), Change::Edited(b)] if (a.id, b.id) == (1, 2))
            );
            assert_eq!(quoted(&t).as_deref(), Some("m1: the code is 99"));
            let got = if deleted {
                t.apply(by(1, 3), ChatPlain::Delete { target: 1 }, None, NOW)
            } else {
                t.expire(6000)
            };
            assert!(matches!(&got[..], [Change::Gone(1), Change::Edited(l)] if l.id == 2));
            assert_eq!(quoted(&t).as_deref(), Some("m1: …"));
        }
        // Also when the original itself has long scrolled out of the log.
        let mut t = Timeline::default();
        t.apply(by(1, 0), text("secret", None, Some(1)), None, NOW);
        t.apply(by(2, 1), text("ok", Some(1), None), None, NOW);
        for i in 2..=MAX_LINES as u64 {
            t.apply(by(3, i), ChatPlain::text("more"), None, NOW);
        }
        assert_eq!(t.all()[0].reply.as_deref(), Some("m1: secret"));
        assert!(matches!(&t.expire(6000)[..], [Change::Edited(l)] if l.id == 2));
        assert!(!format!("{:?}", t.all()).contains("secret"));
    }

    #[test]
    fn quotes_are_short_and_one_line() {
        let l = ChatLine::new("bob", "first line\nsecond");
        assert_eq!(quote(&l), "bob: first line…");
        assert_eq!(quote(&ChatLine::new("bob", "hi")), "bob: hi");
        assert!(quote(&ChatLine::new("b", "x".repeat(500))).chars().count() < 70);
    }
}
