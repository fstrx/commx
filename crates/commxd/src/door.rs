//! The door: how many strangers may be connected before they've joined
//! anything.
//!
//! When it's crowded, whoever has been standing there longest without saying a
//! word goes first, so silent connections can't keep people with an invite
//! out. One address gets only a few places. Tor connections all come from
//! this machine and have no address to count; there, invite-only onion
//! services and tor's proof of work do that job.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

/// Connections in the handshake/join phase at once.
pub const MAX_PREAUTH: usize = 64;
/// ...from one address.
pub const MAX_PER_IP: usize = 8;

struct Visitor {
    id: u64,
    ip: IpAddr,
    spoke: bool,
    /// Tells the connection to leave.
    leave: oneshot::Sender<()>,
}

#[derive(Default)]
struct Hall {
    next: u64,
    /// Oldest first.
    visitors: Vec<Visitor>,
}

#[derive(Clone, Default)]
pub struct Door(Arc<Mutex<Hall>>);

/// One connection's place at the door; dropping it frees the place.
pub struct Pass {
    door: Door,
    id: u64,
}

impl Door {
    fn hall(&self) -> std::sync::MutexGuard<'_, Hall> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Let a new connection in, showing out a silent one if need be. The
    /// receiver gets a `()` when this connection has to go itself.
    pub fn enter(&self, ip: IpAddr) -> Option<(Pass, oneshot::Receiver<()>)> {
        let mut h = self.hall();
        let same = |v: &Visitor| v.ip == ip;
        if !ip.is_loopback() && h.visitors.iter().filter(|v| same(v)).count() >= MAX_PER_IP {
            let i = h.visitors.iter().position(|v| same(v) && !v.spoke)?;
            let _ = h.visitors.remove(i).leave.send(());
        }
        if h.visitors.len() >= MAX_PREAUTH {
            let i = h.visitors.iter().position(|v| !v.spoke)?;
            let _ = h.visitors.remove(i).leave.send(());
        }
        h.next += 1;
        let id = h.next;
        let (leave, left) = oneshot::channel();
        h.visitors.push(Visitor { id, ip, spoke: false, leave });
        Some((Pass { door: self.clone(), id }, left))
    }
}

impl Pass {
    /// This connection has sent something.
    pub fn spoke(&self) {
        if let Some(v) = self.door.hall().visitors.iter_mut().find(|v| v.id == self.id) {
            v.spoke = true;
        }
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        self.door.hall().visitors.retain(|v| v.id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_visitors_make_room_and_talking_ones_stay() {
        let d = Door::default();
        let lo: IpAddr = [127, 0, 0, 1].into();
        let mut all: Vec<_> = (0..MAX_PREAUTH).map(|_| d.enter(lo).unwrap()).collect();
        all[0].0.spoke();
        let (_p, _l) = d.enter(lo).expect("a silent one is shown out");
        assert!(all[0].1.try_recv().is_err());
        assert!(all[1].1.try_recv().is_ok(), "told to leave");
        all.iter().for_each(|(p, _)| p.spoke());
        _p.spoke();
        assert!(d.enter(lo).is_none(), "everyone is busy joining");
        all.truncate(1);
        assert!(d.enter(lo).is_some(), "places are freed");
    }

    #[test]
    fn one_address_gets_few_places() {
        let d = Door::default();
        let (a, b): (IpAddr, IpAddr) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        let mine: Vec<_> = (0..MAX_PER_IP).map(|_| d.enter(a).unwrap()).collect();
        mine.iter().for_each(|(p, _)| p.spoke());
        assert!(d.enter(a).is_none());
        assert!(d.enter(b).is_some());
    }
}
