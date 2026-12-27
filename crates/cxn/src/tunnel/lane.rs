//! Tunnel records waiting to go out on one link. Every tunnel has its own
//! line and they take turns, so one download can't hold up the others. The
//! link's writer takes a record only when it can send it, and that's when the
//! sender gets its credit back: nothing piles up behind a slow link.

use commx_core::wire::WireMsg;
use commx_core::RoomId;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

use super::mux::Mux;
use super::{CREDIT_STEP, MAX_PER_MEMBER};

/// A tunnel as one link knows it: the `peer` its messages name, and its id.
pub(crate) type Key = ([u8; 32], [u8; 16]);

/// Lines one link may have, refusals included. Past that, whoever keeps
/// asking gets no answer.
const MAX_LINES: usize = 4 * MAX_PER_MEMBER;

/// What a record costs its sender: small ones aren't free.
pub(crate) fn cost(data: &[u8]) -> u32 {
    data.len().max(256) as u32
}

/// Whose credit a record used, and so who gets it back once it's out.
pub(crate) enum Payer {
    /// A member's end: the host tells it (`TunnelCredit`).
    Nobody,
    /// The host's own end.
    Own(Arc<Mux>),
    /// The host carries it for a member on another link.
    Member { lane: Lane, key: Key, used: Arc<AtomicU32> },
}

struct Record {
    msg: WireMsg,
    cost: u32,
    payer: Payer,
}

struct Line {
    room_id: RoomId,
    out: VecDeque<Record>,
    /// Credit we owe the member on this link.
    owed: u32,
    /// Has a turn coming.
    queued: bool,
    /// Gone once it's empty.
    closing: bool,
}

#[derive(Default)]
struct State {
    lines: HashMap<Key, Line>,
    turns: VecDeque<Key>,
    /// The link is gone.
    dead: bool,
}

#[derive(Default)]
struct Inner {
    st: Mutex<State>,
    wake: Notify,
}

#[derive(Clone, Default)]
pub(crate) struct Lane(Arc<Inner>);

impl Lane {
    fn st(&self) -> MutexGuard<'_, State> {
        self.0.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The very same link?
    pub fn is(&self, other: &Lane) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn open(&self, room_id: RoomId, key: Key) {
        let mut st = self.st();
        if !st.dead {
            let line =
                Line { room_id, out: VecDeque::new(), owed: 0, queued: false, closing: false };
            st.lines.insert(key, line);
        }
    }

    pub fn push(&self, key: Key, msg: WireMsg, cost: u32, payer: Payer) {
        let mut st = self.st();
        let Some(line) = st.lines.get_mut(&key).filter(|l| !l.closing) else { return };
        line.out.push_back(Record { msg, cost, payer });
        self.queue(&mut st, key);
    }

    /// Last word on this tunnel, after what's still waiting.
    pub fn close(&self, key: Key, reason: u8) {
        let mut st = self.st();
        let Some(line) = st.lines.get_mut(&key).filter(|l| !l.closing) else { return };
        line.closing = true;
        line.owed = 0;
        let msg =
            WireMsg::TunnelClose { room_id: line.room_id, tunnel: key.1, peer: key.0, reason };
        line.out.push_back(Record { msg, cost: 0, payer: Payer::Nobody });
        self.queue(&mut st, key);
    }

    /// Say no to a tunnel that was never opened.
    pub fn refuse(&self, room_id: RoomId, key: Key, reason: u8) {
        let known = {
            let st = self.st();
            st.lines.contains_key(&key) || st.lines.len() >= MAX_LINES
        };
        if !known {
            self.open(room_id, key);
            self.close(key, reason);
        }
    }

    /// The far end closed it: nothing more to say here.
    pub fn forget(&self, key: &Key) {
        // What was waiting holds other lanes, so let go of it outside the lock.
        let gone = self.st().lines.remove(key);
        drop(gone);
    }

    /// Give the member on this link its credit back.
    pub fn grant(&self, key: Key, bytes: u32) {
        let mut st = self.st();
        let Some(line) = st.lines.get_mut(&key).filter(|l| !l.closing) else { return };
        line.owed = line.owed.saturating_add(bytes);
        if line.owed >= CREDIT_STEP {
            self.queue(&mut st, key);
        }
    }

    fn queue(&self, st: &mut State, key: Key) {
        if let Some(line) = st.lines.get_mut(&key) {
            if !std::mem::replace(&mut line.queued, true) {
                st.turns.push_back(key);
                self.0.wake.notify_one();
            }
        }
    }

    /// The next message for this link. For the link's writer alone.
    pub async fn next(&self) -> Arc<WireMsg> {
        loop {
            if let Some(msg) = self.pop() {
                return Arc::new(msg);
            }
            self.0.wake.notified().await;
        }
    }

    fn pop(&self) -> Option<WireMsg> {
        let record = {
            let mut st = self.st();
            loop {
                let key = st.turns.pop_front()?;
                let Some(line) = st.lines.get_mut(&key) else { continue };
                line.queued = false;
                let record = if line.owed >= CREDIT_STEP {
                    let bytes = std::mem::take(&mut line.owed);
                    let (room_id, (peer, tunnel)) = (line.room_id, key);
                    let msg = WireMsg::TunnelCredit { room_id, tunnel, peer, bytes };
                    Some(Record { msg, cost: 0, payer: Payer::Nobody })
                } else {
                    line.out.pop_front()
                };
                if !line.out.is_empty() {
                    line.queued = true;
                    st.turns.push_back(key);
                } else if line.closing {
                    st.lines.remove(&key);
                }
                if let Some(r) = record {
                    break r;
                }
            }
        };
        // Only now, without the lock: this touches other lanes.
        match record.payer {
            Payer::Nobody => {}
            Payer::Own(mux) => mux.grant(record.cost),
            Payer::Member { lane, key, used } => {
                used.fetch_sub(record.cost, Ordering::Relaxed);
                lane.grant(key, record.cost);
            }
        }
        Some(record.msg)
    }

    /// The link is gone, and everything waiting for it.
    pub fn shut(&self) {
        let gone = {
            let mut st = self.st();
            st.dead = true;
            st.turns.clear();
            std::mem::take(&mut st.lines)
        };
        drop(gone);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(t: u8, n: usize) -> WireMsg {
        WireMsg::TunnelData { room_id: [0; 16], tunnel: [t; 16], peer: [0; 32], data: vec![0; n] }
    }

    fn who(m: &WireMsg) -> u8 {
        match m {
            WireMsg::TunnelData { tunnel, .. } => tunnel[0],
            WireMsg::TunnelClose { tunnel, .. } => 100 + tunnel[0],
            WireMsg::TunnelCredit { bytes, .. } => {
                assert!(*bytes >= CREDIT_STEP);
                200
            }
            _ => panic!(),
        }
    }

    fn key(t: u8) -> Key {
        ([0; 32], [t; 16])
    }

    #[test]
    fn tunnels_take_turns_and_close_last() {
        let lane = Lane::default();
        for t in 1..=3 {
            lane.open([0; 16], key(t));
        }
        for _ in 0..4 {
            lane.push(key(1), data(1, 10), 256, Payer::Nobody);
        }
        lane.close(key(1), 0);
        // Too late.
        lane.push(key(1), data(1, 10), 256, Payer::Nobody);
        lane.push(key(2), data(2, 10), 256, Payer::Nobody);
        lane.push(key(3), data(3, 10), 256, Payer::Nobody);
        let order: Vec<u8> = std::iter::from_fn(|| lane.pop()).map(|m| who(&m)).collect();
        assert_eq!(order, [1, 2, 3, 1, 1, 1, 101]);
        assert_eq!(lane.st().lines.len(), 2, "the closed one is gone");
    }

    #[test]
    fn credit_goes_back_when_a_record_leaves_not_before() {
        let (from, to) = (Lane::default(), Lane::default());
        let used = Arc::new(AtomicU32::new(3 * CREDIT_STEP));
        from.open([0; 16], key(1));
        to.open([0; 16], key(1));
        for _ in 0..3 {
            let payer = Payer::Member { lane: from.clone(), key: key(1), used: used.clone() };
            to.push(key(1), data(1, 10), CREDIT_STEP, payer);
        }
        assert!(from.pop().is_none(), "nothing has moved yet");
        to.pop().unwrap();
        assert_eq!(used.load(Ordering::Relaxed), 2 * CREDIT_STEP);
        assert_eq!(who(&from.pop().unwrap()), 200);
        // Two at once make one message.
        to.pop().unwrap();
        to.pop().unwrap();
        assert_eq!(who(&from.pop().unwrap()), 200);
        assert!(from.pop().is_none());
    }

    #[test]
    fn a_dead_link_keeps_nothing_and_refusals_are_bounded() {
        let lane = Lane::default();
        for t in 0..2000u32 {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&t.to_be_bytes());
            lane.refuse([0; 16], ([0; 32], id), 3);
        }
        assert_eq!(lane.st().lines.len(), MAX_LINES);
        lane.shut();
        assert!(lane.pop().is_none());
        lane.open([0; 16], key(1));
        lane.push(key(1), data(1, 10), 256, Payer::Nobody);
        assert!(lane.pop().is_none());
    }
}
