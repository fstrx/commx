//! Silent-drop detection (SPEC §10.3, OPEN-1).
//!
//! A member never shows its own submission until the host's block brings it
//! back, so everyone sees one order. That makes the block an acknowledgement:
//! a host that discards a valid `Submit` is caught when the block never
//! comes. Members remember what they submitted, by the payload's signature,
//! and warn once it's overdue. The tracker holds signatures only, never
//! content.
//!
//! Time is passed in as milliseconds so the daemon can use a monotonic clock
//! and the browser `Date.now()`.

use std::collections::VecDeque;

/// How long a submission may take to come back in a block.
pub const SUBMIT_TIMEOUT_MS: u64 = 10_000;
/// Most submissions tracked at once. The host's rate limit (burst 20) keeps
/// an honest room well below this; past it the oldest is forgotten.
pub const MAX_PENDING: usize = 64;

/// What was submitted, for the warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Message,
    File,
    Call,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Message => "message",
            Kind::File => "file",
            Kind::Call => "call",
        }
    }
}

struct Entry {
    sig: Vec<u8>,
    kind: Kind,
    at_ms: u64,
}

/// A member's own submissions that haven't come back yet, oldest first.
#[derive(Default)]
pub struct PendingSubmits {
    q: VecDeque<Entry>,
}

impl PendingSubmits {
    /// A payload signed `sig` went to the host at `now_ms`.
    pub fn track(&mut self, sig: &[u8], kind: Kind, now_ms: u64) {
        if self.q.len() == MAX_PENDING {
            self.q.pop_front();
        }
        self.q.push_back(Entry { sig: sig.to_vec(), kind, at_ms: now_ms });
    }

    /// One of our payloads came back in a block.
    pub fn confirm(&mut self, sig: &[u8]) {
        self.q.retain(|e| e.sig != sig);
    }

    /// Stop waiting for one submission (the host said why it refused it).
    /// Returns what it was, if we were waiting.
    pub fn refused(&mut self, sig: &[u8]) -> Option<Kind> {
        let i = self.q.iter().position(|e| e.sig == sig)?;
        self.q.remove(i).map(|e| e.kind)
    }

    /// Stop waiting for everything of one kind, e.g. our call when someone
    /// else's got there first.
    pub fn forget(&mut self, kind: Kind) {
        self.q.retain(|e| e.kind != kind);
    }

    /// Removes and returns the submissions overdue at `now_ms`, oldest first.
    /// A clock that steps backwards delays warnings; it never invents them.
    pub fn overdue(&mut self, now_ms: u64) -> Vec<Kind> {
        let mut out = Vec::new();
        while let Some(e) = self.q.front() {
            if now_ms.saturating_sub(e.at_ms) < SUBMIT_TIMEOUT_MS {
                break;
            }
            out.push(e.kind);
            self.q.pop_front();
        }
        out
    }

    /// Still waiting for this one?
    pub fn waiting(&self, sig: &[u8]) -> bool {
        self.q.iter().any(|e| e.sig == sig)
    }

    /// Give up on everything, returning how many there were.
    pub fn clear(&mut self) -> usize {
        std::mem::take(&mut self.q).len()
    }

    pub fn len(&self) -> usize {
        self.q.len()
    }

    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }
}

/// The room line for an overdue submission.
pub fn warning(kind: Kind) -> String {
    format!(
        "⚠ your {} never came back from the host after {} s: it may have been dropped (rate limit or a misbehaving host)",
        kind.as_str(),
        SUBMIT_TIMEOUT_MS / 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_submissions_never_warn() {
        let mut p = PendingSubmits::default();
        p.track(b"sig-a", Kind::Message, 0);
        p.track(b"sig-b", Kind::File, 1);
        p.confirm(b"sig-a");
        p.confirm(b"sig-b");
        assert!(p.is_empty());
        assert!(p.overdue(SUBMIT_TIMEOUT_MS * 10).is_empty());
    }

    #[test]
    fn only_overdue_ones_are_reported_oldest_first() {
        let mut p = PendingSubmits::default();
        p.track(b"a", Kind::Message, 0);
        p.track(b"b", Kind::Call, 4_000);
        p.track(b"c", Kind::File, 9_000);
        assert!(p.overdue(SUBMIT_TIMEOUT_MS - 1).is_empty());
        assert_eq!(p.overdue(14_000), vec![Kind::Message, Kind::Call]);
        assert_eq!(p.len(), 1);
        // Reported once, then forgotten.
        assert_eq!(p.overdue(19_000), vec![Kind::File]);
        assert!(p.overdue(100_000).is_empty());
    }

    #[test]
    fn confirming_out_of_order_works() {
        let mut p = PendingSubmits::default();
        p.track(b"a", Kind::Message, 0);
        p.track(b"b", Kind::Message, 0);
        p.confirm(b"b");
        assert_eq!(p.overdue(SUBMIT_TIMEOUT_MS), vec![Kind::Message]);
    }

    #[test]
    fn refused_and_forgotten_ones_never_warn() {
        let mut p = PendingSubmits::default();
        p.track(b"a", Kind::Message, 0);
        p.track(b"b", Kind::Call, 0);
        assert_eq!(p.refused(b"a"), Some(Kind::Message));
        assert_eq!(p.refused(b"a"), None);
        p.forget(Kind::Call);
        assert!(p.overdue(SUBMIT_TIMEOUT_MS).is_empty());
    }

    #[test]
    fn clock_stepping_back_does_not_warn() {
        let mut p = PendingSubmits::default();
        p.track(b"a", Kind::Message, 50_000);
        assert!(p.overdue(1_000).is_empty());
    }

    #[test]
    fn bounded() {
        let mut p = PendingSubmits::default();
        for i in 0..(MAX_PENDING as u64 + 10) {
            p.track(&i.to_be_bytes(), Kind::Message, i);
        }
        assert_eq!(p.len(), MAX_PENDING);
    }
}
