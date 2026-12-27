//! Which ports programs here listen on, and for whom.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::mpsc;

use super::mux::Stream;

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
    allow: Allow,
    tx: mpsc::Sender<Stream>,
    no: u64,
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
        let ok = match &open.allow {
            Allow::Everyone => true,
            Allow::Only(set) => set.contains(who),
        };
        ok.then(|| open.tx.clone())
    }

    /// `None` if the port is taken.
    pub fn listen(self: &Arc<Self>, port: u16, allow: Allow) -> Option<Listener> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut map = self.map();
        if map.contains_key(&port) {
            return None;
        }
        let (tx, rx) = mpsc::channel(BACKLOG);
        let no = NEXT.fetch_add(1, Ordering::Relaxed);
        map.insert(port, Open { allow, tx, no });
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

    /// The next stream; [`Stream::peer`] is who opened it. `None` when the
    /// network has ended.
    pub async fn accept(&mut self) -> Option<Stream> {
        loop {
            let s = self.rx.recv().await?;
            // They may have given up while it waited here.
            if s.accept() {
                return Some(s);
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let mut map = self.ports.map();
        // Somebody else may have the port by now.
        if map.get(&self.port).is_some_and(|o| o.no == self.no) {
            map.remove(&self.port);
        }
    }
}
