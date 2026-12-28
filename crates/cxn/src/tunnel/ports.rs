//! Which ports programs here listen on, and for whom.

use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::mpsc;

use super::dgram::Datagram;
use super::mux::{Stream, UNREACHABLE};
use crate::fading::Fading;

/// Streams waiting for the program to take them.
const BACKLOG: usize = 32;
/// Datagrams waiting for it. Then the oldest goes.
const INBOX: usize = 256;
/// Programs that asked for any port get one from here on.
const FIRST_FREE: u16 = 49152;

/// Who may connect to a port.
#[derive(Clone, Debug)]
pub enum Allow {
    /// Every member of the network, now and later.
    Everyone,
    /// These members, by signing key.
    Only(HashSet<[u8; 32]>),
}

struct Open<T> {
    name: String,
    allow: Allow,
    to: T,
    no: u64,
    /// Others are told about it.
    listed: bool,
}

impl<T> Open<T> {
    fn allows(&self, who: &[u8; 32]) -> bool {
        match &self.allow {
            Allow::Everyone => true,
            Allow::Only(set) => set.contains(who),
        }
    }
}

type Table<T> = Mutex<HashMap<u16, Open<T>>>;

fn hold<T>(table: &Table<T>) -> MutexGuard<'_, HashMap<u16, Open<T>>> {
    table.lock().unwrap_or_else(|e| e.into_inner())
}

/// `None` whether nothing listens there or it isn't for them.
fn find<T: Clone>(table: &Table<T>, port: u16, who: &[u8; 32]) -> Option<T> {
    let map = hold(table);
    let open = map.get(&port)?;
    open.allows(who).then(|| open.to.clone())
}

/// `None` if the port is taken. Otherwise the number to give it back with.
fn take<T>(
    table: &Table<T>,
    (port, listed): (u16, bool),
    name: &str,
    allow: Allow,
    to: T,
) -> Option<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut map = hold(table);
    if map.contains_key(&port) {
        return None;
    }
    let no = NEXT.fetch_add(1, Ordering::Relaxed);
    map.insert(port, Open { name: name.to_string(), allow, to, no, listed });
    Some(no)
}

/// Streams and datagrams have ports of their own, as TCP and UDP do.
#[derive(Default)]
pub(crate) struct Ports {
    streams: Table<mpsc::Sender<Stream>>,
    dgrams: Table<Fading<Datagram>>,
}

impl Ports {
    pub fn find(&self, port: u16, who: &[u8; 32]) -> Option<mpsc::Sender<Stream>> {
        find(&self.streams, port, who)
    }

    pub fn find_dgrams(&self, port: u16, who: &[u8; 32]) -> Option<Fading<Datagram>> {
        find(&self.dgrams, port, who)
    }

    /// What this member may use, by port, and whether it takes datagrams. Not
    /// listed: port 0, where they ask, and ports that only wait for answers.
    pub fn list(&self, who: &[u8; 32]) -> Vec<(u16, bool, String)> {
        fn theirs<T>(t: &Table<T>, udp: bool, who: &[u8; 32]) -> Vec<(u16, bool, String)> {
            let map = hold(t);
            let shown = map.iter().filter(|(_, o)| o.listed && o.allows(who));
            shown.map(|(p, o)| (*p, udp, o.name.clone())).collect()
        }
        let mut list = theirs(&self.streams, false, who);
        list.extend(theirs(&self.dgrams, true, who));
        list.sort();
        list
    }

    /// `None` if the port is taken.
    pub fn listen(self: &Arc<Self>, port: u16, name: &str, allow: Allow) -> Option<Listener> {
        let (tx, rx) = mpsc::channel(BACKLOG);
        let no = take(&self.streams, (port, port != 0), name, allow, tx)?;
        Some(Listener { place: Place { ports: self.clone(), udp: false, port, no }, rx })
    }

    /// The same for datagrams. With port 0 it's any free one, and not listed.
    pub fn take_dgrams(self: &Arc<Self>, port: u16, name: &str, allow: Allow) -> Option<Inbox> {
        let queue = Fading::new(INBOX);
        let listed = port != 0;
        let one = |port| {
            let no = take(&self.dgrams, (port, listed), name, allow.clone(), queue.clone())?;
            Some(Place { ports: self.clone(), udp: true, port, no })
        };
        let place = if listed {
            one(port)?
        } else {
            (0..100).find_map(|_| one(rand::thread_rng().gen_range(FIRST_FREE..=u16::MAX)))?
        };
        Some(Inbox { place, queue })
    }

    /// The network is over: every listener hears about it.
    pub fn clear(&self) {
        let gone = std::mem::take(&mut *hold(&self.streams));
        drop(gone);
        hold(&self.dgrams).drain().for_each(|(_, o)| o.to.close());
    }
}

/// Takes in datagrams on one port, until it's dropped.
pub(crate) struct Inbox {
    place: Place,
    queue: Fading<Datagram>,
}

impl Inbox {
    pub fn port(&self) -> u16 {
        self.place.port
    }

    pub fn place(&self) -> Place {
        self.place.clone()
    }

    /// `None` when the network has ended.
    pub async fn next(&self) -> Option<Datagram> {
        self.queue.next().await
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        self.place.free();
    }
}

/// Takes in streams on one port of a network, until it's dropped.
pub struct Listener {
    place: Place,
    rx: mpsc::Receiver<Stream>,
}

impl Listener {
    pub fn port(&self) -> u16 {
        self.place.port
    }

    pub(crate) fn place(&self) -> Place {
        self.place.clone()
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
        self.place.free();
    }
}

/// A listener's place, for whoever needs it back before the listener is gone.
#[derive(Clone)]
pub(crate) struct Place {
    ports: Arc<Ports>,
    udp: bool,
    port: u16,
    no: u64,
}

impl Place {
    pub fn free(&self) {
        // Somebody else may have the port by now.
        if self.udp {
            let mut map = hold(&self.ports.dgrams);
            if map.get(&self.port).is_some_and(|o| o.no == self.no) {
                if let Some(o) = map.remove(&self.port) {
                    o.to.close();
                }
            }
        } else {
            let mut map = hold(&self.ports.streams);
            if map.get(&self.port).is_some_and(|o| o.no == self.no) {
                map.remove(&self.port);
            }
        }
    }
}
