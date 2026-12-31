//! Tunnels between two members (CXN.md §5): the host carries them, and can't
//! read, change or fake what's inside.
//!
//! - `lane.rs`: records waiting for a link, tunnel by tunnel
//! - `end.rs`: the task at each end
//! - `mux.rs`: the streams inside
//! - `ports.rs`: who listens where
//! - `dgram.rs`: datagrams, which belong to a tunnel but don't wait in it
//! - `direct.rs`: links between two members that don't need the host
//!
//! This file is what a network knows about tunnels: which end here, and, for
//! the host, which it carries.

pub(crate) mod dgram;
pub(crate) mod direct;
mod end;
mod lane;
mod mux;
mod ports;
#[cfg(test)]
mod tests;

use commx_core::room::MemberInfo;
use commx_core::text::clean;
use commx_core::wire::{WireMsg, DATAGRAMS, KNOCKS, TUNNELS};
use commx_core::RoomId;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::app::{lock, App, PeerKind, Shared};
use crate::link::Bucket;
use crate::network::{Network, Role};
use crate::node::Node;
use crate::udp::UdpPath;
use end::{End, In};
use lane::{cost, Key, Payer};
use mux::{Mux, Phase};

pub use dgram::{Datagram, Life, MAX_DATAGRAM};
pub(crate) use lane::Lane;
pub use mux::Stream;
pub use ports::{Allow, Listener, Offer};
pub(crate) use ports::{Inbox, Place, Ports};

/// Largest record. With what's around it, it fills a 16 KiB frame.
pub(crate) const MAX_RECORD: usize = 16 * 1024 - 96;
/// Most stream data in one record.
pub(crate) const MAX_DATA: usize = MAX_RECORD - 32;
/// What one end may have on its way to the host, per tunnel.
pub(crate) const TUNNEL_CREDIT: u32 = 256 * 1024;
/// Credit goes back in steps of this.
pub(crate) const CREDIT_STEP: u32 = TUNNEL_CREDIT / 16;
const MAX_PER_PAIR: usize = 4;
pub(crate) const MAX_PER_MEMBER: usize = 64;
/// New tunnels per member: sustained per second, and burst.
pub(crate) const OPEN_RATE: f64 = 5.0;
pub(crate) const OPEN_BURST: f64 = 20.0;
/// Past this, new streams get a new tunnel, with new keys.
pub(crate) const MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// For a handshake, or for the other end to take a stream.
const LIMIT: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 10 });
const LIMIT_TOR: Duration = Duration::from_secs(60);
/// Records waiting for one end's task. It never waits for anything but these,
/// so there are rarely any.
const INBOX: usize = 8;

/// Why there's no connection, or no longer one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Gone {
    #[error("the network ended: {0}")]
    Network(String),
    #[error("tunnels are off here")]
    Off,
    #[error("they can't be reached")]
    Unreachable,
    /// Nothing listens there, or it isn't for us: the answer is the same.
    #[error("refused")]
    Refused,
    #[error("their program can't be reached")]
    NoProgram,
    #[error("too many connections")]
    TooMany,
    #[error("no answer")]
    TimedOut,
    #[error("the other end cancelled it")]
    Cancelled,
    #[error("closed")]
    Closed,
    /// Somebody broke the rules: the host by meddling, or the other end.
    #[error("the connection was tampered with")]
    Broken,
    #[error("a datagram holds at most {MAX_DATAGRAM} bytes")]
    TooBig,
    /// A datagram past the limit of 256 KiB a second. It's lost.
    #[error("too many datagrams at once")]
    TooFast,
    #[error("the host told the two of you different things about who is in the network")]
    ListsDiffer,
    /// Heard from the link, so there's no need to say it back.
    #[doc(hidden)]
    #[error("{0}")]
    Told(Box<Gone>),
}

impl Gone {
    fn plain(self) -> Self {
        match self {
            Gone::Told(why) => *why,
            why => why,
        }
    }

    /// For `TunnelClose`.
    fn code(&self) -> u8 {
        match self {
            Gone::Closed | Gone::Cancelled => 0,
            Gone::Unreachable | Gone::Off => 1,
            Gone::Refused | Gone::NoProgram => 2,
            Gone::TooMany | Gone::TooBig | Gone::TooFast => 3,
            Gone::Broken | Gone::ListsDiffer => 4,
            Gone::TimedOut => 5,
            Gone::Network(_) => 6,
            Gone::Told(why) => why.code(),
        }
    }

    /// The host says so, or the other end through it: a hint, no more.
    fn from_close(code: u8) -> Self {
        match code {
            0 => Gone::Closed,
            2 => Gone::Refused,
            3 => Gone::TooMany,
            4 => Gone::Broken,
            5 => Gone::TimedOut,
            6 => Gone::Network("it's over for them".into()),
            _ => Gone::Unreachable,
        }
    }

    fn from_reset(code: u8) -> Self {
        match code {
            mux::REFUSED => Gone::Refused,
            mux::UNREACHABLE => Gone::NoProgram,
            mux::TOO_MANY => Gone::TooMany,
            _ => Gone::Cancelled,
        }
    }
}

impl From<Gone> for std::io::Error {
    fn from(why: Gone) -> Self {
        use std::io::ErrorKind::*;
        let kind = match why {
            Gone::Refused | Gone::NoProgram | Gone::TooMany => ConnectionRefused,
            Gone::TooBig => InvalidInput,
            Gone::TooFast => WouldBlock,
            Gone::Unreachable | Gone::Off => NotConnected,
            Gone::TimedOut => TimedOut,
            _ => ConnectionAborted,
        };
        Self::new(kind, why)
    }
}

/// Where a member stands: position in the log, and who is in the network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Greeting {
    next_seq: u64,
    head: [u8; 32],
    members: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Compared {
    Same,
    Different,
    /// They've seen blocks we haven't, yet.
    Behind,
    /// It's about a time we weren't there, or too long ago.
    CantTell,
}

fn list_hash(members: &[MemberInfo]) -> [u8; 32] {
    let mut list: Vec<_> =
        members.iter().map(|m| (m.id.sign_pk, m.id.dh_pk, clean(&m.name))).collect();
    list.sort();
    let bytes = postcard::to_allocvec(&list).unwrap_or_default();
    blake3::derive_key("cxn member list v0", &bytes)
}

/// Both ends of a tunnel in a fixed order, and its id.
type Pair = ([u8; 32], [u8; 32], [u8; 16]);

fn pair(a: [u8; 32], b: [u8; 32], tunnel: [u8; 16]) -> Pair {
    (a.min(b), a.max(b), tunnel)
}

/// Host: a tunnel between two others.
struct Carried {
    /// Each side's link, and what it has on its way. Same order as in [`Pair`].
    sides: [(Lane, Arc<AtomicU32>); 2],
}

pub(crate) struct EndHandle {
    mux: Arc<Mux>,
    lane: Lane,
    way: Way,
}

/// How a tunnel gets to the other end.
enum Way {
    /// Through the host's link, or if we're the host, theirs. What comes for
    /// the end's task goes in here.
    Host(mpsc::Sender<In>),
    /// By a link of its own, which brings its records itself.
    Direct {
        /// For datagrams, if UDP doesn't get through.
        queue: dgram::Queue,
        udp: Option<Box<UdpPath>>,
        /// Outside Tor, though the network is over Tor.
        shown: bool,
    },
}

impl EndHandle {
    fn direct(&self) -> bool {
        matches!(self.way, Way::Direct { .. })
    }

    fn shown(&self) -> bool {
        matches!(self.way, Way::Direct { shown: true, .. })
    }

    fn inbox(&self) -> Option<mpsc::Sender<In>> {
        match &self.way {
            Way::Host(tx) => Some(tx.clone()),
            Way::Direct { .. } => None,
        }
    }
}

/// Everything a network knows about tunnels.
pub(crate) struct Tunnels {
    /// What each peer can do, from joining. A member only knows the host's.
    pub features: HashMap<[u8; 32], u64>,
    /// Tunnels that end here, by who is at the other end.
    pub ends: HashMap<([u8; 32], [u8; 16]), EndHandle>,
    carried: HashMap<Pair, Carried>,
    pub ports: Arc<Ports>,
    /// The member list's hash, and since which block it has been that.
    lists: VecDeque<(u64, [u8; 32])>,
    /// When each member joined, for those who came after us.
    joined: HashMap<[u8; 32], u64>,
    /// Members whose list was the same as ours, and up to which block.
    confirmed: HashMap<[u8; 32], u64>,
    /// Direct links wanted, if the other member does too.
    direct: bool,
    /// Over Tor: also ones that aren't, which show our IP address.
    show_ip: bool,
    talks: HashMap<[u8; 32], direct::Talk>,
    /// Our IPv4 address outside, as the host sees it.
    pub seen_at: Option<std::net::Ipv4Addr>,
    /// Bytes of datagrams we may send, to everyone together.
    dgrams_out: Bucket,
    /// When datagrams last asked for a new tunnel in place of an old one.
    renewed: Option<Instant>,
    /// Tests: a host that meddles with what it carries.
    #[cfg(test)]
    pub meddle: Option<tests::Meddler>,
}

impl Tunnels {
    pub fn new(next_seq: u64, members: &[MemberInfo], over_tor: bool) -> Self {
        Self {
            features: HashMap::new(),
            ends: HashMap::new(),
            carried: HashMap::new(),
            ports: Arc::default(),
            lists: VecDeque::from([(next_seq, list_hash(members))]),
            joined: HashMap::new(),
            confirmed: HashMap::new(),
            direct: over_tor,
            show_ip: false,
            talks: HashMap::new(),
            seen_at: None,
            dgrams_out: Bucket::new(dgram::RATE, dgram::BURST),
            renewed: None,
            #[cfg(test)]
            meddle: None,
        }
    }

    /// Did this peer say, when joining, that it can do this?
    pub fn can(&self, peer: &[u8; 32], feature: u64) -> bool {
        self.features.get(peer).is_some_and(|f| f & feature != 0)
    }

    /// Everything stops, and listeners hear about it.
    pub fn end(&mut self, why: Gone) {
        self.ends.drain().for_each(|(_, e)| e.mux.end(why.clone()));
        self.carried.clear();
        self.ports.clear();
    }

    /// The UDP path of a direct link.
    pub fn direct_udp(&mut self, end: &([u8; 32], [u8; 16])) -> Option<&mut Box<UdpPath>> {
        match &mut self.ends.get_mut(end)?.way {
            Way::Direct { udp, .. } => udp.as_mut(),
            Way::Host(_) => None,
        }
    }

    /// Whoever dialled keeps the path open.
    pub fn ping_direct(&mut self) {
        for e in self.ends.values_mut() {
            if let Way::Direct { udp: Some(u), .. } = &mut e.way {
                // The other end pings too until it hears us: that opens the
                // way through its router.
                if e.mux.opener() || !u.fresh() {
                    u.maybe_ping();
                }
            }
        }
    }

    fn busy(&self, who: &[u8; 32]) -> usize {
        self.carried.keys().filter(|(a, b, _)| a == who || b == who).count()
    }
}

impl Drop for Tunnels {
    fn drop(&mut self) {
        self.end(Gone::Network("it's gone".into()));
    }
}

/// What has to happen once the lock is released.
pub(crate) enum Todo {
    /// Hand it to an end's task. Waiting for that is what slows down a peer
    /// that sends faster than we decrypt.
    Deliver { inbox: mpsc::Sender<In>, what: In, refund: Option<(Lane, Key, u32)> },
    /// Someone wants a tunnel with us.
    Answer { who: [u8; 32], tunnel: [u8; 16], first: Vec<u8> },
}

impl Todo {
    pub async fn run<A: App>(self, shared: &Shared<A>, id: RoomId) {
        match self {
            Todo::Deliver { inbox, what, refund } => {
                let _ = inbox.send(what).await;
                if let Some((lane, key, bytes)) = refund {
                    lane.grant(key, bytes);
                }
            }
            Todo::Answer { who, tunnel, first } => {
                let mut app = lock(shared);
                if let Some(net) = app.node().network_mut(&id) {
                    net.start_end(shared, who, tunnel, Some(first));
                }
            }
        }
    }
}

/// The record-keeping behind §5.4: did the host tell everyone the same?
impl Network {
    /// The member list may have changed with the newest block.
    pub(crate) fn note_members(&mut self, joined: Option<[u8; 32]>) {
        let seq = self.chain.next_seq;
        let t = &mut self.tunnels;
        t.lists.push_back((seq, list_hash(&self.members)));
        // Keep what's needed to look back as far as the chain can.
        let oldest = seq.saturating_sub(commx_core::chain::SEEN_WINDOW as u64);
        while t.lists.get(1).is_some_and(|(from, _)| *from <= oldest) {
            t.lists.pop_front();
        }
        if let Some(pk) = joined {
            t.joined.insert(pk, seq);
        }
        let members = &self.members;
        let here = |pk: &[u8; 32]| members.iter().any(|m| m.id.sign_pk == *pk);
        t.features.retain(|pk, _| here(pk));
        t.joined.retain(|pk, _| here(pk));
        t.confirmed.retain(|pk, _| here(pk));
    }

    pub(crate) fn greeting(&self) -> Greeting {
        Greeting {
            next_seq: self.chain.next_seq,
            head: self.chain.head,
            members: list_hash(&self.members),
        }
    }

    pub(crate) fn compare(&self, g: &Greeting) -> Compared {
        if g.next_seq > self.chain.next_seq {
            return Compared::Behind;
        }
        let list = self.tunnels.lists.iter().rev().find(|(from, _)| *from <= g.next_seq);
        match (self.chain.head_at(g.next_seq), list) {
            (Some(head), Some((_, members))) if head == g.head && *members == g.members => {
                Compared::Same
            }
            (Some(_), Some(_)) => Compared::Different,
            _ => Compared::CantTell,
        }
    }

    pub(crate) fn confirm(&mut self, by: [u8; 32], seq: u64) {
        let at = self.tunnels.confirmed.entry(by).or_insert(seq);
        *at = seq.max(*at);
    }

    /// Who else has the same key for this member's name, from comparing lists
    /// with them. Without anyone it's only the host's word. The host doesn't
    /// count, and neither do they themselves.
    pub fn confirmed_by(&self, pk: &[u8; 32]) -> Vec<String> {
        let t = &self.tunnels;
        let since = t.joined.get(pk).copied().unwrap_or(0);
        self.members
            .iter()
            .filter(|m| m.id.sign_pk != *pk && m.id != self.host.id)
            .filter(|m| t.confirmed.get(&m.id.sign_pk).is_some_and(|at| *at >= since))
            .map(|m| m.name.clone())
            .collect()
    }
}

/// Moving records.
impl Network {
    /// The link that leads to a member (for members: to anyone).
    fn lane_to(&self, pk: &[u8; 32]) -> Option<&Lane> {
        match &self.role {
            Role::Host { peers } => peers.get(pk).map(|p| &p.tunnels),
            Role::Member { host } => self.lost.is_none().then_some(&host.tunnels),
        }
    }

    /// Whoever carries for us, or whom we'd carry for, has to know tunnels:
    /// others can't even decode the messages.
    fn knows_tunnels(&self, pk: &[u8; 32]) -> bool {
        self.knows(pk, TUNNELS)
    }

    fn knows(&self, pk: &[u8; 32], feature: u64) -> bool {
        let next = if self.is_host() { pk } else { &self.host.id.sign_pk };
        self.tunnels.can(next, feature)
    }

    fn is_member(&self, pk: &[u8; 32]) -> bool {
        self.members.iter().any(|m| m.id.sign_pk == *pk)
    }

    /// Tunnel messages from a link. Ours to answer, or to pass on.
    pub(crate) fn on_tunnel(&mut self, from: PeerKind, msg: WireMsg) -> Option<Todo> {
        let (tunnel, peer) = match &msg {
            WireMsg::TunnelOpen { room_id, tunnel, peer, .. }
            | WireMsg::TunnelData { room_id, tunnel, peer, .. }
            | WireMsg::TunnelCredit { room_id, tunnel, peer, .. }
            | WireMsg::TunnelClose { room_id, tunnel, peer, .. }
                if *room_id == self.id =>
            {
                (*tunnel, *peer)
            }
            _ => return None,
        };
        match from {
            PeerKind::Host => self.ours(peer, tunnel, msg),
            PeerKind::Member(who) if !self.knows_tunnels(&who) => None,
            PeerKind::Member(who) if peer == self.my_pk() => self.ours(who, tunnel, msg),
            PeerKind::Member(who) => {
                #[cfg(test)]
                if let Some(mut f) = self.tunnels.meddle.take() {
                    let msgs = f(self, who, msg);
                    self.tunnels.meddle = Some(f);
                    msgs.into_iter().for_each(|(who, peer, m)| self.carry(who, peer, tunnel, m));
                    return None;
                }
                self.carry(who, peer, tunnel, msg);
                None
            }
        }
    }

    /// May this link open one more tunnel right now?
    fn may_open(&mut self, who: &[u8; 32]) -> bool {
        match &mut self.role {
            Role::Host { peers } => peers.get_mut(who).is_some_and(|p| p.opens.take()),
            Role::Member { host } => host.opens.take(),
        }
    }

    /// A tunnel that ends here.
    fn ours(&mut self, who: [u8; 32], tunnel: [u8; 16], msg: WireMsg) -> Option<Todo> {
        // As our link names it: the host's own tunnels are with "the host".
        let key = (if self.is_host() { self.my_pk() } else { who }, tunnel);
        let end = self.tunnels.ends.get(&(who, tunnel));
        match msg {
            WireMsg::TunnelOpen { data, .. } => {
                let taken = end.is_some();
                let carried = || self.tunnels.ends.iter().filter(|(_, e)| !e.direct());
                let with_them = carried().filter(|((pk, _), _)| *pk == who).count();
                let full = with_them >= MAX_PER_PAIR || carried().count() >= MAX_PER_MEMBER;
                let reason = if !self.may_open(&who) || full {
                    3
                } else if !self.is_member(&who) || who == self.my_pk() {
                    1
                } else if taken || data.len() > MAX_RECORD {
                    4
                } else {
                    return Some(Todo::Answer { who, tunnel, first: data });
                };
                self.lane_to(&who)?.refuse(self.id, key, reason);
                None
            }
            WireMsg::TunnelData { data, .. } => {
                let refund = self.is_host().then(|| (end.map(|e| e.lane.clone()), cost(&data)));
                let refund = refund.and_then(|(lane, c)| Some((lane?, key, c)));
                Some(Todo::Deliver { inbox: end?.inbox()?, what: In::Data(data), refund })
            }
            WireMsg::TunnelCredit { bytes, .. } => {
                if !self.is_host() {
                    end.filter(|e| !e.direct())?.mux.grant(bytes);
                }
                None
            }
            WireMsg::TunnelClose { reason, .. } => {
                let end = end?;
                let inbox = end.inbox()?;
                end.lane.forget(&key);
                Some(Todo::Deliver { inbox, what: In::Close(reason), refund: None })
            }
            _ => None,
        }
    }

    /// Host: a record on its way from one member to another.
    fn carry(&mut self, who: [u8; 32], peer: [u8; 32], tunnel: [u8; 16], msg: WireMsg) {
        let id = self.id;
        let at = pair(who, peer, tunnel);
        // How each side's link names it.
        let (from_key, to_key) = ((peer, tunnel), (who, tunnel));
        match msg {
            WireMsg::TunnelOpen { data, .. } => {
                let Some(from) = self.lane_to(&who).cloned() else { return };
                if self.tunnels.carried.contains_key(&at) {
                    return;
                }
                let to = self
                    .lane_to(&peer)
                    .cloned()
                    .filter(|_| who != peer && self.is_member(&peer) && self.knows_tunnels(&peer));
                let t = &self.tunnels;
                let between = t.carried.keys().filter(|(a, b, _)| (*a, *b) == (at.0, at.1)).count();
                let full = between >= MAX_PER_PAIR
                    || t.busy(&who) >= MAX_PER_MEMBER
                    || t.busy(&peer) >= MAX_PER_MEMBER;
                if !self.may_open(&who) || full {
                    return from.refuse(id, from_key, 3);
                }
                let Some(to) = to else { return from.refuse(id, from_key, 1) };
                if data.len() > MAX_RECORD {
                    return from.refuse(id, from_key, 4);
                }
                from.open(id, from_key);
                to.open(id, to_key);
                let mut sides = [(from, Arc::default()), (to, Arc::default())];
                if who != at.0 {
                    sides.reverse();
                }
                self.tunnels.carried.insert(at, Carried { sides });
                self.forward(who, peer, tunnel, data, true);
            }
            WireMsg::TunnelData { data, .. } => self.forward(who, peer, tunnel, data, false),
            WireMsg::TunnelClose { reason, .. } => {
                let Some(c) = self.tunnels.carried.remove(&at) else { return };
                let [(from, _), (to, _)] = c.towards(who == at.0);
                from.forget(&from_key);
                to.close(to_key, reason);
            }
            // Only hosts give credit.
            _ => {}
        }
    }

    fn forward(
        &mut self,
        who: [u8; 32],
        peer: [u8; 32],
        tunnel: [u8; 16],
        data: Vec<u8>,
        open: bool,
    ) {
        let at = pair(who, peer, tunnel);
        let Some(c) = self.tunnels.carried.get(&at) else { return };
        let [(from, used), (to, _)] = c.towards(who == at.0);
        let cost = cost(&data);
        let before = used.fetch_add(cost, Ordering::Relaxed);
        if data.len() > MAX_RECORD || before.saturating_add(cost) > TUNNEL_CREDIT {
            // More than we lent them.
            from.close((peer, tunnel), 4);
            to.close((who, tunnel), 4);
            self.tunnels.carried.remove(&at);
            return;
        }
        let room_id = self.id;
        // Whatever they wrote there, it's from them.
        let msg = if open {
            WireMsg::TunnelOpen { room_id, tunnel, peer: who, data }
        } else {
            WireMsg::TunnelData { room_id, tunnel, peer: who, data }
        };
        let payer = Payer::Member { lane: from.clone(), key: (peer, tunnel), used: used.clone() };
        to.push((who, tunnel), msg, cost, payer);
    }

    /// Someone's link or membership is gone: so are their tunnels. Compares
    /// with what is, so it can be called at any time.
    pub(crate) fn sweep_tunnels(&mut self) {
        if self.tunnels.ends.is_empty() && self.tunnels.carried.is_empty() {
            return;
        }
        let up = |net: &Self, pk: &[u8; 32], lane: &Lane| {
            net.moved.is_none()
                && net.is_member(pk)
                && net.lane_to(pk).is_some_and(|now| now.is(lane))
        };
        let gone: Vec<_> = self
            .tunnels
            .ends
            .iter()
            .filter(|((who, _), e)| {
                // A direct link doesn't need ours to the host. If that's gone
                // for good, the network ends, and this with it.
                let fine = if e.direct() {
                    self.moved.is_none()
                        && self.tunnels.direct
                        && (!e.shown() || self.tunnels.show_ip)
                        && self.is_member(who)
                } else {
                    up(self, who, &e.lane)
                };
                !fine || matches!(e.mux.phase(), Phase::Over(_))
            })
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if let Some(e) = self.tunnels.ends.remove(&k) {
                e.mux.end(Gone::Unreachable);
            }
        }
        let gone: Vec<Pair> = self
            .tunnels
            .carried
            .iter()
            .filter(|((a, b, _), c)| !up(self, a, &c.sides[0].0) || !up(self, b, &c.sides[1].0))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if let Some(c) = self.tunnels.carried.remove(&k) {
                c.sides[0].0.close((k.1, k.2), 1);
                c.sides[1].0.close((k.0, k.2), 1);
            }
        }
    }

    /// Start the task for a tunnel that ends here. `first`: they opened it.
    fn start_end<A: App>(
        &mut self,
        shared: &Shared<A>,
        who: [u8; 32],
        tunnel: [u8; 16],
        first: Option<Vec<u8>>,
    ) -> Option<Arc<Mux>> {
        let lane = self.lane_to(&who)?.clone();
        let key = (if self.is_host() { self.my_pk() } else { who }, tunnel);
        lane.open(self.id, key);
        if let (true, Some(m)) = (self.is_host(), &first) {
            lane.grant(key, cost(m));
        }
        let mux = Mux::new(first.is_none(), who);
        let (tx, inbox) = mpsc::channel(INBOX);
        let handle = EndHandle { mux: mux.clone(), lane: lane.clone(), way: Way::Host(tx) };
        self.tunnels.ends.insert((who, tunnel), handle);
        let end = End {
            shared: shared.clone(),
            id: self.id,
            me: self.me.clone(),
            opener: first.is_none(),
            tunnel,
            mux: mux.clone(),
            ports: self.tunnels.ports.clone(),
            inbox,
            lane,
            key,
            about: self.id,
            last_hop: self.is_host(),
            direct: false,
            limit: self.patience(),
        };
        tokio::spawn(end.run(first));
        Some(mux)
    }

    /// The same, on a link of its own.
    fn start_direct<A: App>(
        &mut self,
        shared: &Shared<A>,
        (who, tunnel): ([u8; 32], [u8; 16]),
        first: Option<Vec<u8>>,
        udp: Option<UdpPath>,
        knocked: bool,
    ) -> direct::Road {
        // Whoever listens in on the handshake of the link learns nothing about
        // us from these.
        let (about, key) = ([0; 16], ([0; 32], tunnel));
        let lane = Lane::default();
        lane.open(about, key);
        let mux = Mux::new(first.is_none(), who);
        let (tx, inbox) = mpsc::channel(INBOX);
        let queue = dgram::Queue::new(dgram::QUEUE);
        let shown = knocked && self.over_tor;
        let way = Way::Direct { queue: queue.clone(), udp: udp.map(Box::new), shown };
        let handle = EndHandle { mux: mux.clone(), lane: lane.clone(), way };
        self.tunnels.ends.insert((who, tunnel), handle);
        let end = End {
            shared: shared.clone(),
            id: self.id,
            me: self.me.clone(),
            opener: first.is_none(),
            tunnel,
            mux: mux.clone(),
            ports: self.tunnels.ports.clone(),
            inbox,
            lane: lane.clone(),
            key,
            about,
            last_hop: true,
            direct: true,
            limit: self.patience(),
        };
        tokio::spawn(end.run(first));
        let ports = self.tunnels.ports.clone();
        direct::Road { tunnel, mux, lane, dgrams: queue, inbox: tx, ports }
    }

    fn patience(&self) -> Duration {
        if self.over_tor {
            LIMIT_TOR
        } else {
            LIMIT
        }
    }

    fn may_reach(&self, who: &[u8; 32]) -> Result<(), Gone> {
        if !self.is_member(who) || *who == self.my_pk() {
            return Err(Gone::Unreachable);
        }
        if !self.knows_tunnels(who) {
            return Err(Gone::Off);
        }
        Ok(())
    }

    /// A tunnel to this member with room for one more stream: one we have, or
    /// a new one.
    fn tunnel_to<A: App>(&mut self, shared: &Shared<A>, who: [u8; 32]) -> Result<Arc<Mux>, Gone> {
        self.may_reach(&who)?;
        let theirs = self.tunnels.ends.iter().filter(|((pk, _), _)| *pk == who);
        let (direct, have): (Vec<_>, Vec<_>) = theirs
            .map(|(_, e)| e)
            .filter(|e| !matches!(e.mux.phase(), Phase::Over(_)))
            .partition(|e| e.direct());
        let usable = |m: &&Arc<Mux>| !m.old() && m.has_room();
        // A direct one once it's up. Until then there's the host.
        let up = direct.iter().map(|e| &e.mux).filter(|m| m.phase() == Phase::Ready);
        if let Some(m) = up.chain(have.iter().map(|e| &e.mux)).find(usable) {
            return Ok(m.clone());
        }
        self.new_tunnel(shared, who)
    }

    /// One more, through the host.
    fn new_tunnel<A: App>(&mut self, shared: &Shared<A>, who: [u8; 32]) -> Result<Arc<Mux>, Gone> {
        if self.lane_to(&who).is_none() {
            return Err(Gone::Unreachable);
        }
        let alive = |((pk, _), e): (&([u8; 32], [u8; 16]), &EndHandle)| {
            *pk == who && !e.direct() && !matches!(e.mux.phase(), Phase::Over(_))
        };
        if self.tunnels.ends.iter().filter(|e| alive(*e)).count() >= MAX_PER_PAIR {
            return Err(Gone::TooMany);
        }
        self.fresh_talk(&who);
        let mut tunnel = [0u8; 16];
        OsRng.fill_bytes(&mut tunnel);
        self.start_end(shared, who, tunnel, None).ok_or(Gone::Unreachable)
    }
}

impl Carried {
    /// Sender's side first.
    fn towards(&self, first_is_sender: bool) -> [&(Lane, Arc<AtomicU32>); 2] {
        let [a, b] = &self.sides;
        if first_is_sender {
            [a, b]
        } else {
            [b, a]
        }
    }
}

impl Node {
    /// Let networks here carry tunnels, and answer them. Set it before
    /// creating or joining any: the others are told while joining.
    pub fn allow_tunnels(&mut self) {
        self.features = TUNNELS | DATAGRAMS | KNOCKS;
    }

    pub(crate) fn has_tunnels(&self) -> bool {
        self.features & TUNNELS != 0
    }

    pub(crate) fn caps(&self) -> commx_core::wire::Caps {
        commx_core::wire::Caps { features: self.features, ..commx_core::wire::Caps::OURS }
    }

    /// Take in streams on a port of a network. `name` is what the others see
    /// it called. `None` if that port is taken, or there's no such network.
    pub fn listen(&mut self, id: &RoomId, port: u16, name: &str, allow: Allow) -> Option<Listener> {
        self.network(id)?.tunnels.ports.listen(port, name, allow)
    }

    /// Take in datagrams on a port, any free one that isn't listed for 0.
    pub(crate) fn take_dgrams(
        &mut self,
        id: &RoomId,
        port: u16,
        name: &str,
        allow: Allow,
    ) -> Option<Inbox> {
        self.network(id)?.tunnels.ports.take_dgrams(port, name, allow)
    }

    pub(crate) fn ports(&self, id: &RoomId) -> Option<Arc<Ports>> {
        Some(self.network(id)?.tunnels.ports.clone())
    }
}

async fn open_on(mux: &Arc<Mux>, port: u16, limit: Duration) -> Result<Stream, Gone> {
    let stream = mux.open(port)?;
    match tokio::time::timeout(limit, stream.opened()).await {
        Ok(res) => res.map(|()| stream),
        Err(_) => Err(Gone::TimedOut),
    }
}

/// Open a stream to a port of another member, by signing key.
pub async fn connect<A: App>(
    shared: &Shared<A>,
    id: &RoomId,
    who: &[u8; 32],
    port: u16,
) -> Result<Stream, Gone> {
    let (mut again, started) = (true, Instant::now());
    loop {
        let (mux, limit) = {
            let mut app = lock(shared);
            let node = app.node();
            if !node.has_tunnels() {
                return Err(Gone::Off);
            }
            let net = node.network_mut(id).ok_or_else(|| Gone::Network("it's gone".to_string()))?;
            (net.tunnel_to(shared, *who)?, net.patience())
        };
        let res = async {
            mux.settled().await?;
            // A direct link may be moments away, and a stream stays where it
            // was opened.
            let pending = || {
                let mut app = lock(shared);
                let net = app.node().network(id);
                net.is_some_and(|n| n.direct_pending(&mux))
            };
            while started.elapsed() < direct::WAIT && pending() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let mux = {
                let mut app = lock(shared);
                let net = app.node().network_mut(id);
                net.ok_or_else(|| Gone::Network("it's gone".to_string()))?
                    .tunnel_to(shared, *who)?
            };
            mux.settled().await?;
            open_on(&mux, port, limit).await
        };
        match res.await {
            // An idle tunnel was closed just as we were going to use it.
            Err(Gone::Closed) if std::mem::take(&mut again) => {}
            res => return res,
        }
    }
}
