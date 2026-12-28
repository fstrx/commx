//! UDP fast path for voice and datagrams in direct-TCP mode.
//!
//! TCP's in-order delivery turns one lost packet into a stall for every frame
//! behind it, which is bad for live audio and games. Each room connection (and
//! each direct link between two members, CXN.md §5.5) therefore also
//! gets a UDP path keyed from its channel secret (`Conn::secret`: both ends
//! know it, nobody else does), so no extra handshake is needed:
//!
//! `datagram = path_id(8) | key_idx(BE32) | nonce(24) | XChaCha20-Poly1305(K[key_idx], postcard(seq, UdpMsg), aad = path_id | key_idx)`
//!
//! `seq` counts up per direction. Each one is accepted once, and only the
//! newest may change where we think the other end is, so a recorded ping sent
//! again from elsewhere can't pull the voice stream there.
//!
//! Each direction has its own key chain, `K[i+1] = KDF(K[i])`. The sender
//! steps forward every 512 datagrams or 30 s and forgets the old key; the
//! receiver keeps the current and previous key and follows the sender
//! forward, committing only once a datagram under the new key authenticates. A
//! few steps are always allowed; a long way (the path was blocked for up to a
//! day) only once a second, because forged datagrams make us do that work. A key taken from a running node opens at most
//! the last minute or so of recorded datagrams.
//!
//! The member pings the host every second; the host learns the member's
//! (possibly NAT-mapped) address only from authenticated pings and answers with
//! a same-size pong, so the socket can't be used for amplification or to aim
//! traffic at third parties. Voice uses the path while it's fresh and falls
//! back to the TCP media lane otherwise. Voice frames inside are still sealed
//! end-to-end with the call key, and datagrams with their tunnel's; this layer
//! only authenticates the hop.
//!
//! Never used in Tor mode: there is no UDP socket at all, so no IP can leak.

use commx_core::crypto::{aead_decrypt, aead_encrypt};
use commx_core::secmem::Locked;
use commx_core::voice::ReplayWindow;
use commx_core::wire::WireMsg;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use crate::app::{lock, pump, App, PeerKind, Shared};
use crate::fading::Fading;
use crate::network::Role;
use crate::node::Node;
use crate::supervise::{contain, io_backoff, supervise};
use crate::tunnel::Life;

/// A path is used for voice only if we heard from the other end this recently.
pub const FRESH: Duration = Duration::from_secs(3);
pub const PING_EVERY: Duration = Duration::from_secs(1);
/// The largest there is: a datagram of the biggest size class. Calls stay far
/// below.
const MAX_DATAGRAM: usize = 1350;
const HEADER: usize = 8 + 4 + 24;
/// Outgoing datagrams queued before we start dropping (they'd be late anyway).
const OUT_QUEUE: usize = 1024;
/// The sender moves to the next key after this many datagrams...
const ROTATE_AFTER: u32 = 512;
/// ...or this long, whichever comes first.
const ROTATE_EVERY: Duration = Duration::from_secs(30);
/// Steps a receiver follows the sender's key chain for any datagram...
const FREE_SKIP: u32 = 4;
/// ...and at most, once every `LONG_SKIP_EVERY` (a day and a half of keys).
const MAX_SKIP: u32 = 4096;
const LONG_SKIP_EVERY: Duration = Duration::from_secs(1);

pub(crate) type Outbox = Fading<(SocketAddr, Vec<u8>)>;

/// What a path belongs to.
#[derive(Clone, Copy)]
pub(crate) enum Via {
    /// A connection between a member and the host.
    Link(PeerKind),
    /// A direct link: who is at the other end, and its tunnel.
    Direct([u8; 32], [u8; 16]),
}

#[derive(Serialize, Deserialize)]
enum UdpMsg {
    Ping,
    Pong,
    Voice(Box<WireMsg>),
    /// What `WireMsg::TunnelDgram` says, about the network the path is for.
    Dgram {
        tunnel: [u8; 16],
        peer: [u8; 32],
        life: u8,
        data: Vec<u8>,
    },
}

fn step(k: &[u8; 32]) -> Locked<32> {
    Locked::from_bytes(&Zeroizing::new(blake3::derive_key("commx udp ratchet v2", k)))
}

struct SendChain {
    idx: u32,
    key: Locked<32>,
    used: u32,
    since: Instant,
    seq: u64,
}

impl SendChain {
    /// The key for the next datagram, stepping (and forgetting) first if due.
    fn next(&mut self) -> (u32, &[u8; 32]) {
        if self.used >= ROTATE_AFTER || self.since.elapsed() >= ROTATE_EVERY {
            self.key = step(self.key.bytes());
            self.idx = self.idx.wrapping_add(1);
            self.used = 0;
            self.since = Instant::now();
        }
        self.used += 1;
        (self.idx, self.key.bytes())
    }
}

struct RecvChain {
    idx: u32,
    key: Locked<32>,
    prev: Option<Locked<32>>,
    seen: ReplayWindow,
    newest: u64,
    long_skip: Option<Instant>,
}

pub(crate) struct UdpPath {
    pub id: [u8; 8],
    /// Behind a mutex so voice can go out through `&self`.
    send: Mutex<SendChain>,
    recv: RecvChain,
    /// Where the other end is. Member side: the host's address from the invite.
    /// Host side: learned from the member's authenticated pings.
    pub remote: Option<SocketAddr>,
    pub last_rx: Option<Instant>,
    last_ping: Option<Instant>,
    out: Outbox,
}

impl UdpPath {
    /// `secret` is the connection's channel secret; `initiator` says which
    /// end dialled (the member).
    pub fn new(
        secret: &[u8; 32],
        initiator: bool,
        remote: Option<SocketAddr>,
        out: Outbox,
    ) -> Self {
        let id_full = blake3::derive_key("commx udp id v2", secret);
        let i2r =
            Locked::from_bytes(&Zeroizing::new(blake3::derive_key("commx udp i2r v2", secret)));
        let r2i =
            Locked::from_bytes(&Zeroizing::new(blake3::derive_key("commx udp r2i v2", secret)));
        let (send, recv) = if initiator { (i2r, r2i) } else { (r2i, i2r) };
        Self {
            id: id_full[..8].try_into().unwrap(),
            send: Mutex::new(SendChain {
                idx: 0,
                key: send,
                used: 0,
                since: Instant::now(),
                seq: 0,
            }),
            recv: RecvChain {
                idx: 0,
                key: recv,
                prev: None,
                seen: ReplayWindow::default(),
                newest: 0,
                long_skip: None,
            },
            remote,
            last_rx: None,
            last_ping: None,
            out,
        }
    }

    pub fn fresh(&self) -> bool {
        self.remote.is_some() && self.last_rx.is_some_and(|t| t.elapsed() < FRESH)
    }

    fn aad(&self, idx: u32) -> [u8; 12] {
        let mut a = [0u8; 12];
        a[..8].copy_from_slice(&self.id);
        a[8..].copy_from_slice(&idx.to_be_bytes());
        a
    }

    fn seal(&self, msg: &UdpMsg) -> Option<Vec<u8>> {
        let mut chain = self.send.lock().unwrap_or_else(|e| e.into_inner());
        chain.seq += 1;
        let plain = Zeroizing::new(postcard::to_allocvec(&(chain.seq, msg)).ok()?);
        let (idx, key) = chain.next();
        let (nonce, ct) = aead_encrypt(key, &plain, &self.aad(idx)).ok()?;
        let mut d = Vec::with_capacity(HEADER + ct.len());
        d.extend_from_slice(&self.id);
        d.extend_from_slice(&idx.to_be_bytes());
        d.extend_from_slice(&nonce);
        d.extend_from_slice(&ct);
        (d.len() <= MAX_DATAGRAM).then_some(d)
    }

    fn send_to(&self, to: SocketAddr, msg: &UdpMsg, life: Option<Duration>) {
        if let Some(d) = self.seal(msg) {
            self.out.push(life, (to, d));
        }
    }

    /// Only if it's [`Self::fresh`]: there's nothing to fall back to here.
    pub fn send_dgram(&self, tunnel: [u8; 16], peer: [u8; 32], life: Life, data: Vec<u8>) {
        if let Some(to) = self.remote {
            let msg = UdpMsg::Dgram { tunnel, peer, life: life as u8, data };
            self.send_to(to, &msg, Some(life.time()));
        }
    }

    /// Send a voice frame over UDP if the path is up. Returns false to make
    /// the caller fall back to TCP.
    pub fn send_voice(&self, msg: &WireMsg) -> bool {
        match self.remote {
            Some(to) if self.fresh() => {
                self.send_to(to, &UdpMsg::Voice(Box::new(msg.clone())), None);
                true
            }
            _ => false,
        }
    }

    /// Member side: keep the path (and any NAT mapping) alive.
    pub fn maybe_ping(&mut self) {
        let due = self.last_ping.is_none_or(|t| t.elapsed() >= PING_EVERY);
        if let (true, Some(to)) = (due, self.remote) {
            self.last_ping = Some(Instant::now());
            self.send_to(to, &UdpMsg::Ping, None);
        }
    }

    /// The message, and whether it's the newest so far.
    fn open(&mut self, datagram: &[u8]) -> Option<(UdpMsg, bool)> {
        let idx = u32::from_be_bytes(datagram.get(8..12)?.try_into().ok()?);
        let nonce: [u8; 24] = datagram.get(12..HEADER)?.try_into().ok()?;
        let ct = &datagram[HEADER..];
        let aad = self.aad(idx);
        let r = &mut self.recv;
        let plain = if idx == r.idx {
            aead_decrypt(r.key.bytes(), &nonce, ct, &aad).ok()?
        } else if idx.wrapping_add(1) == r.idx {
            aead_decrypt(r.prev.as_ref()?.bytes(), &nonce, ct, &aad).ok()?
        } else if idx > r.idx && idx - r.idx <= MAX_SKIP {
            if idx - r.idx > FREE_SKIP {
                if r.long_skip.is_some_and(|t| t.elapsed() < LONG_SKIP_EVERY) {
                    return None;
                }
                r.long_skip = Some(Instant::now());
            }
            // The sender moved on. Follow it, but only keep the new keys
            // if this datagram really is under them.
            let mut prev = Locked::from_bytes(r.key.bytes());
            let mut k = step(r.key.bytes());
            for _ in r.idx + 1..idx {
                prev = k;
                k = step(prev.bytes());
            }
            let plain = aead_decrypt(k.bytes(), &nonce, ct, &aad).ok()?;
            (r.idx, r.key, r.prev) = (idx, k, Some(prev));
            plain
        } else {
            return None;
        };
        let (seq, msg): (u64, UdpMsg) = postcard::from_bytes(&plain).ok()?;
        if !r.seen.commit(seq) {
            return None;
        }
        let newest = seq > r.newest;
        r.newest = r.newest.max(seq);
        Some((msg, newest))
    }
}

/// Bind the UDP socket and start the send/receive tasks. Returns the outbox
/// connections use to send.
pub(crate) fn start<A: App>(shared: Shared<A>, socket: UdpSocket) -> (Outbox, [AbortHandle; 2]) {
    let socket = Arc::new(socket);
    let out = Outbox::new(OUT_QUEUE);
    let rx = out.clone();
    let tx_sock = socket.clone();
    let sender = supervise("udp sender", move || {
        let (rx, sock) = (rx.clone(), tx_sock.clone());
        async move {
            let v6 = sock.local_addr().is_ok_and(|a| a.is_ipv6());
            while let Some((mut to, d)) = rx.next().await {
                // An IPv6 socket reaches IPv4 peers under their mapped address.
                if let (true, std::net::IpAddr::V4(ip)) = (v6, to.ip()) {
                    to.set_ip(ip.to_ipv6_mapped().into());
                }
                let _ = sock.send_to(&d, to).await;
            }
        }
    });
    let receiver = supervise("udp receiver", move || {
        let (shared, socket) = (shared.clone(), socket.clone());
        async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, from) = match socket.recv_from(&mut buf).await {
                    Ok(x) => x,
                    // Windows: something we sent earlier found nobody there.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => {
                        io_backoff().await;
                        continue;
                    }
                };
                if !(HEADER + 16..=MAX_DATAGRAM).contains(&n) {
                    continue;
                }
                on_datagram(&shared, &buf[..n], from);
            }
        }
    });
    (out, [sender, receiver])
}

fn on_datagram<A: App>(shared: &Shared<A>, d: &[u8], from: SocketAddr) {
    let path: [u8; 8] = d[..8].try_into().unwrap();
    let mut app = lock(shared);
    let Some((id, via)) = app.node().udp_index.get(&path).copied() else { return };
    // Fault boundary: a datagram can cost at most its network.
    let done = contain(|| {
        if let Some((kind, voice)) = app.node().datagram(id, via, path, d, from) {
            app.on_message(id, kind, voice);
        }
    });
    if done.is_err() {
        app.node().fault(&id);
    }
    pump(&mut *app);
}

impl Node {
    /// Returns the voice frame in it, if that's what it was.
    fn datagram(
        &mut self,
        id: commx_core::RoomId,
        via: Via,
        path_id: [u8; 8],
        d: &[u8],
        from: SocketAddr,
    ) -> Option<(PeerKind, WireMsg)> {
        let tunnels = self.has_tunnels();
        let path = self.nets.get_mut(&id).and_then(|net| match (&mut net.role, via) {
            (Role::Host { peers }, Via::Link(PeerKind::Member(pk))) => {
                peers.get_mut(&pk).and_then(|p| p.udp.as_mut())
            }
            (Role::Member { host }, Via::Link(PeerKind::Host)) => host.udp.as_mut(),
            (_, Via::Direct(who, tunnel)) => net.tunnels.direct_udp(&(who, tunnel)),
            _ => None,
        });
        let Some(path) = path else {
            self.udp_index.remove(&path_id);
            return None;
        };
        // Unauthenticated datagrams are dropped without any reply.
        let (msg, newest) = path.open(d)?;
        path.last_rx = Some(Instant::now());
        match msg {
            UdpMsg::Ping => {
                // The side that was dialled: this is how
                // it learns (and tracks NAT changes of) the other's address.
                if newest {
                    path.remote = Some(from);
                    path.send_to(from, &UdpMsg::Pong, None);
                }
                None
            }
            UdpMsg::Pong => None,
            UdpMsg::Voice(v) if matches!(*v, WireMsg::Voice { room_id, .. } if room_id == id) => {
                let Via::Link(kind) = via else { return None };
                self.nets.get_mut(&id)?.touch(kind);
                Some((kind, *v))
            }
            UdpMsg::Voice(_) => None,
            UdpMsg::Dgram { tunnel, peer, life, data } => {
                let net = self.nets.get_mut(&id).filter(|_| tunnels)?;
                match via {
                    Via::Link(kind) if net.moved.is_none() && net.lost.is_none() => {
                        net.touch(kind);
                        net.on_dgram(kind, (tunnel, peer), life, data);
                    }
                    Via::Link(_) => {}
                    // It carries one tunnel, whatever they call it.
                    Via::Direct(who, tunnel) => {
                        net.on_direct_dgram(&(who, tunnel), life, &data);
                    }
                }
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (UdpPath, UdpPath) {
        let out = Outbox::new(4);
        (UdpPath::new(&[7; 32], true, None, out.clone()), UdpPath::new(&[7; 32], false, None, out))
    }

    #[test]
    fn paths_from_the_same_channel_interoperate() {
        let (a, mut b) = pair();
        let out = Outbox::new(4);
        let mut other = UdpPath::new(&[8; 32], false, None, out);
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, other.id);
        let d = a.seal(&UdpMsg::Ping).unwrap();
        assert!(other.open(&d).is_none(), "foreign path can't open");
        let mut bad = d.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(b.open(&bad).is_none(), "tampered");
        assert!(matches!(b.open(&d), Some((UdpMsg::Ping, true))));
        assert!(b.open(&d).is_none(), "replayed");
        let (old, new) = (a.seal(&UdpMsg::Ping).unwrap(), a.seal(&UdpMsg::Ping).unwrap());
        assert!(matches!(b.open(&new), Some((_, true))));
        assert!(matches!(b.open(&old), Some((_, false))), "late: fine, but moves nothing");
        // Each direction has its own keys: a datagram doesn't open on its sender's side.
        let mut a = a;
        assert!(a.open(&d).is_none());
        // ping and pong are the same size: no amplification
        assert_eq!(a.seal(&UdpMsg::Ping).unwrap().len(), a.seal(&UdpMsg::Pong).unwrap().len());
    }

    #[test]
    fn keys_ratchet_and_old_ones_are_gone() {
        let (a, mut b) = pair();
        let first = a.seal(&UdpMsg::Ping).unwrap();
        // Push the sender three keys on.
        for _ in 0..3 * ROTATE_AFTER {
            a.seal(&UdpMsg::Ping).unwrap();
        }
        let later = a.seal(&UdpMsg::Ping).unwrap();
        assert_eq!(u32::from_be_bytes(later[8..12].try_into().unwrap()), 3);
        assert!(matches!(b.open(&later), Some((UdpMsg::Ping, _))), "receiver follows forward");
        assert!(b.open(&first).is_none(), "and can't go back");
        // A forged index far ahead doesn't move the receiver.
        let mut forged = later.clone();
        forged[8..12].copy_from_slice(&40u32.to_be_bytes());
        assert!(b.open(&forged).is_none());
        assert_eq!(b.recv.idx, 3);
        // After a long block the receiver still catches up, but forged long
        // jumps cost us at most one attempt a second.
        for _ in 0..200 * ROTATE_AFTER {
            a.send.lock().unwrap().next();
        }
        let after = a.seal(&UdpMsg::Ping).unwrap();
        assert!(b.open(&after).is_none(), "the forged one used up this second");
        b.recv.long_skip = None;
        assert!(matches!(b.open(&after), Some((UdpMsg::Ping, true))));
    }
}
