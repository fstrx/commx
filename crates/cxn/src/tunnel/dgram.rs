//! Datagrams (CXN.md §6.1): sent once, maybe lost, maybe overtaken, and
//! thrown out by whoever holds one that has waited too long. The host does
//! that too, without being able to read them.
//!
//! They belong to a tunnel, which gives them their keys and proves who is at
//! the other end, but they don't go through it: nothing waits for a lost one.

use commx_core::crypto::{aead_decrypt, aead_encrypt_with};
use commx_core::secmem::Locked;
use commx_core::wire::{WireMsg, DATAGRAMS};
use commx_core::RoomId;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use super::mux::{Mux, Phase};
use super::{Gone, Ports, Way};
use crate::app::{lock, App, PeerKind, Shared};
use crate::fading::Fading;
use crate::link::{Bucket, Outgoing};
use crate::network::{Network, Role};

/// Most bytes in one: what QUIC needs, and what many games send.
pub const MAX_DATAGRAM: usize = 1200;
/// What an observer can tell sizes apart by. Up to the fourth it fits a path
/// that only carries 1280 bytes, the least IPv6 allows. The last needs 1394.
const SIZES: [usize; 5] = [128, 256, 512, 1024, MAX_DATAGRAM + 8];
const COUNTER: usize = 8;
const TAG: usize = 16;

/// Bytes a member may send, all datagrams together: a second, and at once.
pub(crate) const RATE: f64 = 256.0 * 1024.0;
pub(super) const BURST: f64 = 64.0 * 1024.0;
/// Whoever checks is more patient than whoever sends: what left evenly may
/// arrive in a bunch.
pub(crate) const BURST_IN: f64 = 2.0 * BURST;
/// Waiting for one TCP connection.
pub(crate) const QUEUE: usize = 512;

/// Datagrams on one key...
const PER_KEY: u64 = 512;
/// ...unless this much time passes first.
const KEY_AGE: Duration = Duration::from_secs(30);
/// Keys a receiver follows a sender forward for any datagram...
const FREE_SKIP: u64 = 4;
/// ...and at most, this often. The path may have been blocked for a while.
const MAX_SKIP: u64 = 4096;
const LONG_SKIP_EVERY: Duration = Duration::from_secs(1);
const WINDOW: u64 = 1024;
/// An old tunnel that no datagram has used for this long isn't needed for them.
pub(super) const LEFT: Duration = Duration::from_secs(10);
/// Between attempts to replace one.
const RENEW: Duration = Duration::from_secs(1);

/// How long a datagram is worth having. It's thrown out when it has waited
/// longer than that in a queue on the way. The time it travels doesn't count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Life {
    /// 50 ms: a shooter, or a call.
    Ms50 = 0,
    /// 100 ms: most games.
    #[default]
    Ms100 = 1,
    /// 250 ms.
    Ms250 = 2,
    /// A second: whatever would rather be late than lost.
    Second = 3,
}

impl Life {
    pub const ALL: [Life; 4] = [Life::Ms50, Life::Ms100, Life::Ms250, Life::Second];

    pub fn time(self) -> Duration {
        Duration::from_millis(match self {
            Life::Ms50 => 50,
            Life::Ms100 => 100,
            Life::Ms250 => 250,
            Life::Second => 1000,
        })
    }

    fn from_code(code: u8) -> Option<Self> {
        Self::ALL.get(code as usize).copied()
    }
}

/// One that arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// The signing key of the member who sent it.
    pub from: [u8; 32],
    /// The port it was sent from. An answer goes there.
    pub port: u16,
    pub bytes: Vec<u8>,
}

fn step(k: &Locked<32>) -> Locked<32> {
    derive("cxn dgram ratchet v0", k.bytes())
}

fn derive(context: &str, secret: &[u8; 32]) -> Locked<32> {
    Locked::from_bytes(&Zeroizing::new(blake3::derive_key(context, secret)))
}

/// `ctr` never repeats, so neither does this.
fn nonce(ctr: u64) -> [u8; 24] {
    let mut n = [0; 24];
    n[16..].copy_from_slice(&ctr.to_be_bytes());
    n
}

struct Sender {
    ctr: u64,
    key: Locked<32>,
    since: Instant,
}

impl Sender {
    /// The next number and its key. The key before is gone for good.
    fn next(&mut self) -> (u64, &[u8; 32]) {
        if self.since.elapsed() >= KEY_AGE && !self.ctr.is_multiple_of(PER_KEY) {
            self.ctr = self.ctr.next_multiple_of(PER_KEY);
        }
        if self.ctr.is_multiple_of(PER_KEY) && self.ctr != 0 {
            self.key = step(&self.key);
            self.since = Instant::now();
        }
        let ctr = self.ctr;
        self.ctr += 1;
        (ctr, self.key.bytes())
    }
}

/// Which numbers were used, the last `WINDOW` of them.
struct Window {
    /// One more than the highest.
    end: u64,
    bits: [u64; WINDOW as usize / 64],
}

impl Window {
    fn at(n: u64) -> (usize, u64) {
        ((n % WINDOW / 64) as usize, 1 << (n % 64))
    }

    fn is_new(&self, n: u64) -> bool {
        let (word, bit) = Self::at(n);
        n >= self.end || (self.end - n <= WINDOW && self.bits[word] & bit == 0)
    }

    fn mark(&mut self, n: u64) {
        if n >= self.end {
            if n - self.end >= WINDOW {
                self.bits = Default::default();
            } else {
                for skipped in self.end..=n {
                    let (word, bit) = Self::at(skipped);
                    self.bits[word] &= !bit;
                }
            }
            self.end = n + 1;
        }
        let (word, bit) = Self::at(n);
        self.bits[word] |= bit;
    }
}

struct Receiver {
    no: u64,
    key: Locked<32>,
    prev: Option<Locked<32>>,
    seen: Window,
    long_skip: Option<Instant>,
    /// Without a host in between, checking the sender's rate is up to us.
    limit: Option<Bucket>,
}

/// One end's keys for the datagrams of a tunnel.
pub(crate) struct Dgrams {
    /// The network and the tunnel.
    about: [u8; 32],
    tx: Mutex<Sender>,
    rx: Mutex<Receiver>,
    /// When one last came or went.
    used: Mutex<Instant>,
}

fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Dgrams {
    /// `secret` is the tunnel's. `direct`: the other end sends right to us.
    pub fn new(
        id: &RoomId,
        tunnel: &[u8; 16],
        secret: &[u8; 32],
        opener: bool,
        direct: bool,
    ) -> Self {
        let (i2r, r2i) = (derive("cxn dgram i2r v0", secret), derive("cxn dgram r2i v0", secret));
        let (ours, theirs) = if opener { (i2r, r2i) } else { (r2i, i2r) };
        let mut about = [0; 32];
        about[..16].copy_from_slice(id);
        about[16..].copy_from_slice(tunnel);
        let now = Instant::now();
        Self {
            about,
            tx: Mutex::new(Sender { ctr: 0, key: ours, since: now }),
            rx: Mutex::new(Receiver {
                no: 0,
                key: theirs,
                prev: None,
                seen: Window { end: 0, bits: Default::default() },
                long_skip: None,
                limit: direct.then(|| Bucket::new(RATE, BURST_IN)),
            }),
            used: Mutex::new(now),
        }
    }

    fn aad(&self, life: Life) -> [u8; 33] {
        let mut aad = [life as u8; 33];
        aad[..32].copy_from_slice(&self.about);
        aad
    }

    pub fn seal(&self, life: Life, (from, to): (u16, u16), bytes: &[u8]) -> Result<Vec<u8>, Gone> {
        let mut plain =
            Zeroizing::new(postcard::to_allocvec(&(to, from, bytes)).map_err(|_| Gone::Broken)?);
        let size = SIZES.into_iter().find(|s| plain.len() <= *s && bytes.len() <= MAX_DATAGRAM);
        plain.resize(size.ok_or(Gone::TooBig)?, 0);
        *hold(&self.used) = Instant::now();
        let mut tx = hold(&self.tx);
        let (ctr, key) = tx.next();
        let ct = aead_encrypt_with(key, &nonce(ctr), &plain, &self.aad(life))
            .map_err(|_| Gone::Broken)?;
        Ok([&ctr.to_be_bytes()[..], &ct].concat())
    }

    /// The port it's for, the one it's from, and what's in it.
    pub fn open(&self, life: Life, data: &[u8]) -> Option<(u16, u16, Vec<u8>)> {
        let (ctr, ct) = data.split_first_chunk::<COUNTER>()?;
        let ctr = u64::from_be_bytes(*ctr);
        let (nonce, aad) = (nonce(ctr), self.aad(life));
        let no = ctr / PER_KEY;
        let mut rx = hold(&self.rx);
        let rx = &mut *rx;
        if rx.limit.as_mut().is_some_and(|l| !l.take_some(data.len() as f64))
            || !rx.seen.is_new(ctr)
        {
            return None;
        }
        let plain = if no == rx.no {
            aead_decrypt(rx.key.bytes(), &nonce, ct, &aad).ok()?
        } else if no + 1 == rx.no {
            aead_decrypt(rx.prev.as_ref()?.bytes(), &nonce, ct, &aad).ok()?
        } else if no > rx.no && no - rx.no <= MAX_SKIP {
            if no - rx.no > FREE_SKIP {
                if rx.long_skip.is_some_and(|t| t.elapsed() < LONG_SKIP_EVERY) {
                    return None;
                }
                rx.long_skip = Some(Instant::now());
            }
            // The sender moved on. Keep the new keys only if this is really
            // from them.
            let mut prev = rx.key.clone();
            let mut key = step(&prev);
            for _ in rx.no + 1..no {
                prev = key;
                key = step(&prev);
            }
            let plain = aead_decrypt(key.bytes(), &nonce, ct, &aad).ok()?;
            (rx.no, rx.key, rx.prev) = (no, key, Some(prev));
            plain
        } else {
            return None;
        };
        rx.seen.mark(ctr);
        *hold(&self.used) = Instant::now();
        let (to, from, bytes): (u16, u16, Vec<u8>) = postcard::from_bytes(&plain).ok()?;
        (bytes.len() <= MAX_DATAGRAM).then_some((to, from, bytes))
    }

    #[cfg(test)]
    pub fn age(&self, by: Duration) {
        hold(&self.tx).since -= by;
    }

    /// Since when none has come or gone.
    pub fn quiet(&self) -> Instant {
        *hold(&self.used)
    }
}

/// Is this what some honest member would send? That's all a host can check.
fn plausible(life: u8, data: &[u8]) -> Option<Life> {
    let ok = SIZES.iter().any(|s| data.len() == COUNTER + s + TAG);
    Life::from_code(life).filter(|_| ok)
}

impl Mux {
    /// One that came in, by whatever way. If it's no good, nothing happens:
    /// anybody can make one up.
    pub(crate) fn on_dgram(&self, ports: &Ports, life: u8, data: &[u8]) {
        let (Some(life), Phase::Ready) = (plausible(life, data), self.phase()) else { return };
        let Some((to, port, bytes)) = self.dgrams.get().and_then(|d| d.open(life, data)) else {
            return;
        };
        if let Some(inbox) = ports.find_dgrams(to, &self.who) {
            inbox.push(None, Datagram { from: self.who, port, bytes });
        }
    }
}

/// Where a datagram can go right now.
enum Road {
    Up(([u8; 32], [u8; 16])),
    /// It's being built.
    Soon(Arc<Mux>),
}

impl Network {
    /// Whoever would carry it to `pk`, or bring it from there, knows
    /// datagrams.
    fn knows_dgrams(&self, pk: &[u8; 32]) -> bool {
        self.knows(pk, DATAGRAMS)
    }

    /// The host told us what it knows, and datagrams aren't among it. That
    /// doesn't change for as long as the network lasts.
    pub(crate) fn never_dgrams(&self) -> bool {
        let host = self.tunnels.features.get(&self.host.id.sign_pk);
        !self.is_host() && host.is_some_and(|f| f & DATAGRAMS == 0)
    }

    /// A datagram from a link. Ours to take, or to pass on.
    pub(crate) fn on_dgram(
        &mut self,
        from: PeerKind,
        (tunnel, peer): ([u8; 16], [u8; 32]),
        life: u8,
        data: Vec<u8>,
    ) {
        let who = match from {
            PeerKind::Host => return self.take_dgram(&(peer, tunnel), life, &data),
            PeerKind::Member(who) => who,
        };
        let Role::Host { peers } = &mut self.role else { return };
        let within = peers.get_mut(&who).is_some_and(|p| p.dgrams_in.take_some(data.len() as f64));
        if !within || !self.knows_dgrams(&who) {
            return;
        }
        if peer == self.my_pk() {
            return self.take_dgram(&(who, tunnel), life, &data);
        }
        #[cfg(test)]
        if let Some(mut f) = self.tunnels.meddle.take() {
            let msg = WireMsg::TunnelDgram { room_id: self.id, tunnel, peer, life, data };
            let msgs = f(self, who, msg);
            self.tunnels.meddle = Some(f);
            for (who, peer, m) in msgs {
                if let WireMsg::TunnelDgram { tunnel, life, data, .. } = m {
                    self.pass_dgram(who, peer, tunnel, life, data);
                }
            }
            return;
        }
        self.pass_dgram(who, peer, tunnel, life, data);
    }

    /// For one of our own ends, that the host brings them to.
    fn take_dgram(&self, end: &([u8; 32], [u8; 16]), life: u8, data: &[u8]) {
        if let Some(e) = self.tunnels.ends.get(end).filter(|e| !e.direct()) {
            e.mux.on_dgram(&self.tunnels.ports, life, data);
        }
    }

    /// Host: only between two who have a tunnel through us.
    fn pass_dgram(&self, who: [u8; 32], peer: [u8; 32], tunnel: [u8; 16], life: u8, data: Vec<u8>) {
        let Some(life) = plausible(life, &data) else { return };
        if self.tunnels.carried.contains_key(&super::pair(who, peer, tunnel))
            && self.knows_dgrams(&peer)
        {
            // Whatever they wrote there, it's from them.
            self.dgram_out(&peer, tunnel, who, life, data);
        }
    }

    /// On the link that leads to `next`.
    fn dgram_out(
        &self,
        next: &[u8; 32],
        tunnel: [u8; 16],
        peer: [u8; 32],
        life: Life,
        data: Vec<u8>,
    ) {
        let link = match &self.role {
            Role::Host { peers } => peers.get(next),
            Role::Member { host } => Some(host),
        };
        if let Some(p) = link {
            p.send_dgram(self.id, tunnel, peer, life, data);
        }
    }

    /// One that came straight from the other end, over UDP.
    pub(crate) fn on_direct_dgram(&self, end: &([u8; 32], [u8; 16]), life: u8, data: &[u8]) {
        if let Some(e) = self.tunnels.ends.get(end).filter(|e| e.direct()) {
            e.mux.on_dgram(&self.tunnels.ports, life, data);
        }
    }

    /// The best way to this member there is. If none is fit for the next hour,
    /// that's the time to start one.
    fn dgram_road<A: App>(&mut self, shared: &Shared<A>, who: [u8; 32]) -> Result<Road, Gone> {
        self.may_reach(&who)?;
        if !self.knows_dgrams(&who) {
            return Err(Gone::Off);
        }
        let theirs = self.tunnels.ends.iter().filter(|((pk, _), _)| *pk == who);
        let alive = theirs.filter(|(_, e)| !matches!(e.mux.phase(), Phase::Over(_)));
        // Over UDP rather than TCP, then without the host rather than with.
        let rank = |e: &super::EndHandle| {
            let udp = match &e.way {
                Way::Direct { udp, .. } => udp.as_ref().is_some_and(|u| u.fresh()),
                Way::Host(_) => self.udp_to(&who),
            };
            (udp, e.direct(), e.mux.born)
        };
        let (mut best, mut soon, mut deaf) = (None, None, false);
        let mut young = false;
        for (at, e) in alive {
            young |= !e.mux.old();
            match e.mux.phase() {
                Phase::Ready if e.mux.dgrams.get().is_none() => deaf = true,
                Phase::Ready => {
                    let r = rank(e);
                    if best.as_ref().is_none_or(|(b, _)| r > *b) {
                        best = Some((r, *at));
                    }
                }
                _ => soon = Some(e.mux.clone()),
            }
        }
        // They told us that they don't know them.
        if deaf && best.is_none() {
            return Err(Gone::Off);
        }
        if let Some((_, at)) = best {
            // The old one is good until the new one is up. If that fails, not
            // every datagram should try again.
            let lately = self.tunnels.renewed.is_some_and(|t| t.elapsed() < RENEW);
            if !young && !lately {
                self.tunnels.renewed = Some(Instant::now());
                let _ = self.new_tunnel(shared, who);
            }
            return Ok(Road::Up(at));
        }
        match soon {
            Some(mux) => Ok(Road::Soon(mux)),
            None => self.new_tunnel(shared, who).map(Road::Soon),
        }
    }

    fn udp_to(&self, who: &[u8; 32]) -> bool {
        match &self.role {
            Role::Host { peers } => peers.get(who).is_some_and(|p| p.has_udp()),
            Role::Member { host } => host.has_udp(),
        }
    }

    fn send_on(
        &mut self,
        at: ([u8; 32], [u8; 16]),
        ports: (u16, u16),
        life: Life,
        bytes: &[u8],
    ) -> Result<(), Gone> {
        let t = &mut self.tunnels;
        let e = t.ends.get(&at).ok_or(Gone::Unreachable)?;
        let data = e.mux.dgrams.get().ok_or(Gone::Off)?.seal(life, ports, bytes)?;
        if !t.dgrams_out.take_some(data.len() as f64) {
            return Err(Gone::TooFast);
        }
        let (who, tunnel) = at;
        match &e.way {
            Way::Direct { queue, udp, .. } => match udp.as_ref().filter(|u| u.fresh()) {
                Some(u) => u.send_dgram(tunnel, [0; 32], life, data),
                None => {
                    let (room_id, peer) = ([0; 16], [0; 32]);
                    let msg =
                        WireMsg::TunnelDgram { room_id, tunnel, peer, life: life as u8, data };
                    queue.push(Some(life.time()), Outgoing::new(msg));
                }
            },
            Way::Host(_) => {
                let peer = if self.is_host() { self.my_pk() } else { who };
                self.dgram_out(&who, tunnel, peer, life, data);
            }
        }
        Ok(())
    }
}

/// Send one to a member's port, from one of ours. The first to somebody waits
/// for a tunnel; after that nothing here waits. It may still get lost, and
/// nobody will say so.
pub(crate) async fn send<A: App>(
    shared: &Shared<A>,
    id: &RoomId,
    who: &[u8; 32],
    ports: (u16, u16),
    life: Life,
    bytes: &[u8],
) -> Result<(), Gone> {
    if bytes.len() > MAX_DATAGRAM {
        return Err(Gone::TooBig);
    }
    let mut waited = 0;
    loop {
        let soon = {
            let mut app = lock(shared);
            let node = app.node();
            if !node.has_tunnels() {
                return Err(Gone::Off);
            }
            let net = node.network_mut(id).ok_or_else(|| Gone::Network("it's gone".to_string()))?;
            match net.dgram_road(shared, *who)? {
                Road::Up(at) => return net.send_on(at, ports, life, bytes),
                Road::Soon(mux) => mux,
            }
        };
        if waited == 3 {
            return Err(Gone::Unreachable);
        }
        waited += 1;
        soon.settled().await?;
    }
}

/// Datagrams on their way out on a TCP connection.
pub(crate) type Queue = Fading<Outgoing>;
