//! Which ports programs here listen on, and for whom.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::mpsc;

use super::mux::{Stream, UNREACHABLE};

/// Streams waiting for the program to take them.
const BACKLOG: usize = 32;

/// Who may connect to a port.
#[derive(Clone, Debug)]
pub enum Allow {
    /// Every member of the network, now and later.
    Everyone,
    /// These members, by signing key.
    Only(HashSet<[u8; 32]>),
}

struct Open {
    name: String,
    allow: Allow,
    tx: mpsc::Sender<Stream>,
    no: u64,
}

impl Open {
    fn allows(&self, who: &[u8; 32]) -> bool {
        match &self.allow {
            Allow::Everyone => true,
            Allow::Only(set) => set.contains(who),
        }
    }
}

#[derive(Default)]
pub(crate) struct Ports(Mutex<HashMap<u16, Open>>);

impl Ports {
    fn map(&self) -> MutexGuard<'_, HashMap<u16, Open>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `None` whether nothing listens there or it isn't for them.
    pub fn find(&self, port: u16, who: &[u8; 32]) -> Option<mpsc::Sender<Stream>> {
        let map = self.map();
        let open = map.get(&port)?;
        open.allows(who).then(|| open.tx.clone())
    }

    /// What this member may use, by port. Port 0, where they ask, isn't listed.
    pub fn list(&self, who: &[u8; 32]) -> Vec<(u16, String)> {
        let map = self.map();
        let theirs = map.iter().filter(|(p, o)| **p != 0 && o.allows(who));
        let mut list: Vec<_> = theirs.map(|(p, o)| (*p, o.name.clone())).collect();
        list.sort();
        list
    }

    /// `None` if the port is taken.
    pub fn listen(self: &Arc<Self>, port: u16, name: &str, allow: Allow) -> Option<Listener> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut map = self.map();
        if map.contains_key(&port) {
            return None;
        }
        let (tx, rx) = mpsc::channel(BACKLOG);
        let no = NEXT.fetch_add(1, Ordering::Relaxed);
        map.insert(port, Open { name: name.to_string(), allow, tx, no });
        Some(Listener { ports: self.clone(), port, no, rx })
    }

    /// The network is over: every listener hears about it.
    pub fn clear(&self) {
        let gone = std::mem::take(&mut *self.map());
        drop(gone);
    }
}

/// Takes in streams on one port of a network, until it's dropped.
pub struct Listener {
    ports: Arc<Ports>,
    port: u16,
    no: u64,
    rx: mpsc::Receiver<Stream>,
}

impl Listener {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn place(&self) -> Place {
        Place { ports: self.ports.clone(), port: self.port, no: self.no }
    }

    /// The next stream; [`Stream::peer`] is who opened it. `None` when the
    /// network has ended.
    pub async fn accept(&mut self) -> Option<Stream> {
        loop {
            if let Some(s) = self.offer().await?.accept() {
                return Some(s);
            }
        }
    }

    /// Like [`Self::accept`], but look at it first.
    pub async fn offer(&mut self) -> Option<Offer> {
        self.rx.recv().await.map(Offer)
    }
}

/// Someone wants a stream and waits for the answer. Dropping it refuses.
pub struct Offer(Stream);

impl Offer {
    pub fn peer(&self) -> [u8; 32] {
        self.0.peer()
    }

    /// `None` if they gave up while it waited here.
    pub fn accept(self) -> Option<Stream> {
        self.0.accept().then_some(self.0)
    }

    /// The program that should answer it isn't there.
    pub fn nobody_home(self) {
        self.0.refuse(UNREACHABLE);
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.place().free();
    }
}

/// A listener's place, for whoever needs it back before the listener is gone.
pub(crate) struct Place {
    ports: Arc<Ports>,
    port: u16,
    no: u64,
}

impl Place {
    pub fn free(&self) {
        let mut map = self.ports.map();
        // Somebody else may have the port by now.
        if map.get(&self.port).is_some_and(|o| o.no == self.no) {
            map.remove(&self.port);
        }
    }
}
