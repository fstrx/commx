//! Programs that speak UDP on both ends. UDP has no connections, so a flow
//! here is everything between one program and one port of a member, until both
//! have been silent for a while.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{interval_at, sleep, sleep_until, Instant};

use super::{may_send, Caller, Callers, Proto, Running, Target};
use crate::api::{Datagrams, Net};
use crate::fading::Fading;
use crate::log::warn;
use crate::supervise::io_backoff;
use crate::tunnel::{Allow, Life, MAX_DATAGRAM};

/// A flow that's silent for this long is over.
const SILENT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });
/// Flows of one member to one exposed program...
const PER_MEMBER: usize = 64;
/// ...and all there may be, there and at one local port.
const FLOWS: usize = 512;
/// Waiting for a flow's task, while it sets up a tunnel for example.
const WAITING: usize = 32;
/// The program at a port may have been replaced by somebody else's.
const LOOK_AGAIN: Duration = Duration::from_secs(5);
/// Room to see that something is too big.
const BUF: usize = 2048;

type Queue = Fading<Vec<u8>>;

/// The running flows, by what tells them apart.
struct Flows<K> {
    all: HashMap<K, Queue>,
    tasks: JoinSet<K>,
}

impl<K: Copy + Eq + Hash + Send + 'static> Flows<K> {
    fn new() -> Self {
        Self { all: HashMap::new(), tasks: JoinSet::new() }
    }

    /// Give it to its flow. `new` starts that if there is none. `akin`: flows
    /// that count towards the same limit.
    fn give<F>(
        &mut self,
        key: K,
        life: Duration,
        bytes: Vec<u8>,
        akin: impl Fn(&K) -> bool,
        new: impl FnOnce(Queue) -> F,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        while let Some(done) = self.tasks.try_join_next() {
            if let Ok(key) = done {
                self.all.remove(&key);
            }
        }
        if let Some(q) = self.all.get(&key) {
            return q.push(Some(life), bytes);
        }
        let akin = self.all.keys().filter(|k| akin(k)).count();
        if self.all.len() >= FLOWS || akin >= PER_MEMBER {
            return;
        }
        let queue = Queue::new(WAITING);
        // Whatever starts a flow waits for as long as setting it up takes.
        queue.push(None, bytes);
        let flow = new(queue.clone());
        self.all.insert(key, queue);
        self.tasks.spawn(async move {
            flow.await;
            key
        });
    }
}

/// Said once: a program that does this does it all the time.
fn too_big(n: usize) {
    static SAID: AtomicBool = AtomicBool::new(false);
    if n > MAX_DATAGRAM && !SAID.swap(true, Ordering::Relaxed) {
        warn(&format!("a program here sent more than {MAX_DATAGRAM} bytes at once: dropped"));
    }
}

/// Somebody sent to a port nobody listens on, and that's how we hear.
fn nobody_there(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset)
}

/// Answer for a port with a local program, until the network ends.
pub(crate) fn expose(d: Datagrams, target: Target, callers: Arc<Callers>) -> Running {
    let task = tokio::spawn(async move {
        let d = Arc::new(d);
        let mut flows = Flows::new();
        while let Some(got) = d.recv().await {
            let who = got.from;
            let (d2, callers) = (d.clone(), callers.clone());
            flows.give(
                (who, got.port),
                d.life().time(),
                got.bytes,
                |k| k.0 == who,
                |q| async move { answer(d2, (who, got.port), q, target, callers).await },
            );
        }
    });
    Running(task.abort_handle())
}

/// A socket the program sees one sender behind.
struct Seat {
    sock: UdpSocket,
    _caller: Option<Caller>,
}

impl Seat {
    async fn new(at: SocketAddr, who: [u8; 32], callers: &Arc<Callers>) -> Option<Self> {
        let from: SocketAddr = match (at, at.ip().is_loopback()) {
            (SocketAddr::V4(_), true) => (Ipv4Addr::LOCALHOST, 0).into(),
            (SocketAddr::V6(_), true) => (Ipv6Addr::LOCALHOST, 0).into(),
            (SocketAddr::V4(_), false) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            (SocketAddr::V6(_), false) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let sock = UdpSocket::bind(from).await.ok()?;
        let port = sock.local_addr().ok()?.port();
        // Before the program sees anything, so it can ask right away.
        let caller = callers.enter(Proto::Udp, port, who);
        sock.connect(at).await.ok()?;
        Some(Self { sock, _caller: Some(caller) })
    }
}

async fn answer(
    d: Arc<Datagrams>,
    (who, port): ([u8; 32], u16),
    queue: Queue,
    target: Target,
    callers: Arc<Callers>,
) {
    let mut places: Vec<SocketAddr> = match target {
        Target::Port(p) => vec![(Ipv4Addr::LOCALHOST, p).into(), (Ipv6Addr::LOCALHOST, p).into()],
        Target::Elsewhere(a) => vec![a],
    };
    let Some(mut seat) = Seat::new(places[0], who, &callers).await else { return };
    let mut buf = vec![0; BUF];
    let mut until = Instant::now() + SILENT;
    let mut last = Vec::new();
    loop {
        tokio::select! {
            Some(bytes) = queue.next() => {
                until = Instant::now() + SILENT;
                let _ = seat.sock.send(&bytes).await;
                last = if places.len() > 1 { bytes } else { Vec::new() };
            }
            res = seat.sock.recv(&mut buf) => match res {
                Ok(n) => {
                    until = Instant::now() + SILENT;
                    // It's there, so that's where it stays.
                    places.truncate(1);
                    too_big(n);
                    let _ = d.send_to(&who, port, &buf[..n]).await;
                }
                Err(e) if nobody_there(&e) && places.len() > 1 => {
                    // Not on IPv4, then. The other one may be.
                    places.remove(0);
                    let Some(s) = Seat::new(places[0], who, &callers).await else { return };
                    seat = s;
                    let _ = seat.sock.send(&last).await;
                }
                Err(e) if nobody_there(&e) => {}
                Err(_) => io_backoff().await,
            },
            _ = sleep_until(until) => return,
        }
    }
}

/// Lead a local port to a member's, for every program of ours that sends
/// something there.
pub(crate) async fn forward(
    net: Net,
    sock: UdpSocket,
    to: ([u8; 32], u16),
    life: Life,
    anyone: bool,
) {
    let Ok(here) = sock.local_addr() else { return };
    let sock = Arc::new(sock);
    let mut flows = Flows::new();
    let mut buf = vec![0; BUF];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) if nobody_there(&e) => continue,
            Err(_) => {
                io_backoff().await;
                continue;
            }
        };
        too_big(n);
        if n > MAX_DATAGRAM {
            continue;
        }
        let (net, sock) = (net.clone(), sock.clone());
        flows.give(
            from,
            life.time(),
            buf[..n].to_vec(),
            |_| false,
            |q| async move {
                if anyone || may_send(from, here).await {
                    pass(net, sock, (from, here), to, q, life, anyone).await;
                } else {
                    // Not to look it up again for each one they send.
                    sleep(LOOK_AGAIN).await;
                }
            },
        );
    }
}

/// Everything between one local program and the member's port.
async fn pass(
    net: Net,
    sock: Arc<UdpSocket>,
    (program, here): (SocketAddr, SocketAddr),
    (who, port): ([u8; 32], u16),
    queue: Queue,
    life: Life,
    anyone: bool,
) {
    let only = Allow::Only([who].into());
    let Ok(d) = net.datagrams_for(0, "", only, life) else { return };
    let mut look = interval_at(Instant::now() + LOOK_AGAIN, LOOK_AGAIN);
    let mut until = Instant::now() + SILENT;
    let still_ours = async {
        loop {
            look.tick().await;
            if !anyone && !may_send(program, here).await {
                return;
            }
        }
    };
    tokio::pin!(still_ours);
    loop {
        tokio::select! {
            Some(bytes) = queue.next() => {
                until = Instant::now() + SILENT;
                let _ = d.send_to(&who, port, &bytes).await;
            }
            got = d.recv() => {
                let Some(got) = got else { return };
                // Only what it talks to may answer.
                if got.port == port {
                    until = Instant::now() + SILENT;
                    let _ = sock.send_to(&got.bytes, program).await;
                }
            }
            _ = &mut still_ours => return,
            _ = sleep_until(until) => return,
        }
    }
}
