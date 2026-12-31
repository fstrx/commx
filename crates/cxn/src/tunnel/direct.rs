//! Direct links (CXN.md §5.5): two members who both want it connect without
//! the host.
//!
//! They agree on it inside a tunnel the host carries but can't read, so it
//! doesn't learn the addresses. The connection then carries exactly one more
//! tunnel, with the same handshake and proofs as any other: it's only the road
//! that's different. New streams take that one, and if it can't be had, they go
//! through the host as before.
//!
//! Two members behind routers that let nothing in can still meet: a router
//! lets in what looks like an answer, so if both connect to each other at the
//! same moment, each takes the other for one ("knocking", §5.6).
//!
//! In a network over Tor, a direct link goes over Tor too, unless both ends say
//! that the other may learn their IP address. Then they knock, and that also
//! goes for the host: it can be reached without an open port (§5.8).

use commx_core::wire::WireMsg;
use commx_core::RoomId;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::dgram;
use super::end::In;
use super::lane::Lane;
use super::mux::{Frame, Mux, Phase};
use super::{Gone, Ports};
use crate::app::{lock, App, Shared};
use crate::network::Network;
use crate::node::{serve_onion, Node};
use crate::router::is_public;
use crate::transport::{tor, Conn, SecureReader, SecureWriter, Spot, Transport, MAX_ADDRS};
use crate::udp::{UdpPath, Via};

/// To connect to one of them, and for the other end to hear about it.
pub(super) const REACH: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });
/// A new onion service takes a while to be found.
const REACH_TOR: Duration = Duration::from_secs(120);
/// To meet by knocking, when what's said about it goes over Tor.
const KNOCK_TOR: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 15 });
/// How long a first stream waits for a direct link, rather than go through
/// the host for the rest of its life. Tor is too slow to wait for.
pub(super) const WAIT: Duration = Duration::from_millis(if cfg!(test) { 10_000 } else { 1500 });
/// Before asking again after a failure. Doubles every time.
const RETRY: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
const RETRY_MAX: Duration = Duration::from_secs(10 * 60);
/// Once it has worked, a broken link is soon replaced.
const AGAIN: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });
/// For last words, and for the other end to close too.
const LINGER: Duration = Duration::from_secs(2);

/// What two ends say about it to each other, inside their tunnel. The opener
/// asks, so that there's only one attempt at a time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Direct {
    /// I'd like a direct link, and don't mind you learning my address.
    Willing,
    /// No, or it didn't work.
    Unwilling,
    /// Neither do I. Here I am.
    Reach(Reach),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Reach {
    /// `ip:port`, or one onion address.
    pub addrs: Vec<String>,
    /// For an onion service that can't be found without it.
    pub onion_key: Option<[u8; 32]>,
    /// Good for one connection.
    pub ticket: [u8; 16],
}

/// Where one end knocks from, so that the other can knock there. First comes
/// that of the one who's about to say [`Direct::Reach`], then the answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Knock {
    pub answer: bool,
    /// One for IPv6 and one for IPv4, at most.
    pub at: Vec<SocketAddr>,
    /// The port of its UDP socket, at the same addresses.
    pub udp: Option<u16>,
}

/// Someone we told where we are.
pub(crate) struct Ticket {
    id: RoomId,
    who: [u8; 32],
    until: Instant,
}

impl Ticket {
    #[cfg(test)]
    pub fn new(id: RoomId, who: [u8; 32], until: Instant) -> Self {
        Self { id, who, until }
    }

    pub fn is_for(&self, id: &RoomId) -> bool {
        self.id == *id
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Stage {
    Idle,
    /// We asked.
    Asked,
    /// They know where we are.
    Offered,
    /// We're trying to reach them.
    Dialing,
}

/// How far two members are.
pub(super) struct Talk {
    stage: Stage,
    since: Instant,
    /// Don't ask before.
    next: Instant,
    pause: Duration,
    /// Don't agree before. Saying yes can make us connect to addresses the
    /// other end picked, and nobody should get to look around our network
    /// that way.
    open_at: Instant,
    /// Where we said that we'd knock from, and the ticket they got.
    ours: Option<(Vec<Spot>, [u8; 16])>,
    /// Where they'll knock from.
    theirs: Option<Knock>,
}

impl Talk {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            stage: Stage::Idle,
            since: now,
            next: now,
            pause: RETRY,
            open_at: now,
            ours: None,
            theirs: None,
        }
    }

    fn at(&mut self, stage: Stage) {
        self.stage = stage;
        self.ours = None;
        self.since = Instant::now();
    }

    fn busy(&self, limit: Duration) -> bool {
        // Both ends may have to try, one after the other.
        self.stage != Stage::Idle && self.since.elapsed() < 2 * limit
    }
}

impl Network {
    /// May members who want the same connect to us directly, and we to them?
    pub fn direct_allowed(&self) -> bool {
        self.tunnels.direct
    }

    /// Is there a link to this member that isn't the host's right now?
    /// Without Tor, the host's own links always are.
    pub fn is_direct(&self, who: &[u8; 32]) -> bool {
        let up = |e: &super::EndHandle| e.direct() && e.mux.phase() == Phase::Ready;
        *who != self.my_pk()
            && (self.with_host(who) && !self.over_tor || self.ends_with(who).any(up))
    }

    /// Is there one outside Tor, though the network is over Tor?
    pub fn is_shown(&self, who: &[u8; 32]) -> bool {
        self.ends_with(who).any(|e| e.shown() && e.mux.phase() == Phase::Ready)
    }

    /// Over Tor: may members learn our IP address if we learn theirs?
    pub fn ip_shown(&self) -> bool {
        self.over_tor && self.tunnels.show_ip
    }

    pub(super) fn ends_with<'a>(
        &'a self,
        who: &'a [u8; 32],
    ) -> impl Iterator<Item = &'a super::EndHandle> {
        self.tunnels.ends.iter().filter(move |((pk, _), _)| pk == who).map(|(_, e)| e)
    }

    /// Is one of the two of us the host?
    fn with_host(&self, who: &[u8; 32]) -> bool {
        self.is_host() || *who == self.host.id.sign_pk
    }

    fn reach_limit(&self, who: &[u8; 32]) -> Duration {
        match self.over_tor {
            false => REACH,
            true if self.with_host(who) => KNOCK_TOR,
            true => REACH_TOR,
        }
    }

    fn knock_limit(&self) -> Duration {
        if self.over_tor {
            KNOCK_TOR
        } else {
            REACH
        }
    }

    /// Do both ends of this tunnel know how, and not mind what it shows?
    pub(super) fn may_knock_on(&self, mux: &Mux) -> bool {
        knocks(mux) && (!self.over_tor || self.tunnels.show_ip)
    }

    /// Would a direct link to them make sense, and don't we have one? The way
    /// to and from the host is direct already, unless it's over Tor and
    /// needn't be.
    fn wants_direct(&self, who: &[u8; 32]) -> bool {
        let good = |m: &Mux| !matches!(m.phase(), Phase::Over(_)) && !m.old();
        self.tunnels.direct
            && self.moved.is_none()
            && (!self.with_host(who) || self.ip_shown())
            && *who != self.my_pk()
            && self.is_member(who)
            && !self.tunnels.ends.iter().any(|((pk, _), e)| pk == who && e.direct() && good(&e.mux))
    }

    /// May a link start now? `knocked`: by knocking. Over Tor somebody may just
    /// have changed their mind about that.
    pub(super) fn takes_direct(&self, who: &[u8; 32], knocked: bool) -> bool {
        self.wants_direct(who) && (!knocked || !self.over_tor || self.tunnels.show_ip)
    }

    /// The same, given what the other end of this tunnel can do. With the host
    /// knocking is the only way: over Tor we're connected already.
    fn wants_direct_on(&self, mux: &Mux) -> bool {
        self.wants_direct(&mux.who) && (!self.with_host(&mux.who) || self.may_knock_on(mux))
    }

    /// The opener of a tunnel, every second: is it time to ask?
    pub(super) fn ask_direct(&mut self, mux: &Mux) -> Option<Direct> {
        if !self.wants_direct_on(mux) {
            return None;
        }
        let who = &mux.who;
        let limit = self.reach_limit(who);
        let t = self.tunnels.talks.entry(*who).or_insert_with(Talk::new);
        let now = Instant::now();
        if t.busy(limit) || now < t.next {
            return None;
        }
        t.at(Stage::Asked);
        t.next = now + t.pause;
        t.pause = (t.pause * 2).min(RETRY_MAX);
        Some(Direct::Willing)
    }

    /// Worth waiting for, before a stream goes through the host?
    pub(super) fn direct_pending(&self, mux: &Mux) -> bool {
        if self.over_tor {
            return false;
        }
        let limit = self.reach_limit(&mux.who);
        // Connected, but still shaking hands?
        let nearly = |((pk, _), e): (&([u8; 32], [u8; 16]), &super::EndHandle)| {
            *pk == mux.who && e.direct() && e.mux.phase() == Phase::Setup
        };
        self.tunnels.ends.iter().any(nearly)
            || self.wants_direct(&mux.who)
                && self.tunnels.talks.get(&mux.who).map_or(mux.opener(), |t| t.busy(limit))
    }

    /// Something new to try with a new tunnel.
    pub(super) fn fresh_talk(&mut self, who: &[u8; 32]) {
        let now = Instant::now();
        let stale = |t: &Talk| t.stage == Stage::Idle && t.next <= now;
        if self.tunnels.talks.get(who).is_some_and(stale) {
            self.tunnels.talks.remove(who);
        }
    }

    fn talk_over(&mut self, who: &[u8; 32], worked: bool) {
        if let Some(t) = self.tunnels.talks.get_mut(who) {
            t.at(Stage::Idle);
            if worked {
                t.next = Instant::now() + AGAIN;
                t.pause = RETRY;
                t.open_at = Instant::now();
            }
        }
    }
}

impl Node {
    /// Direct links in this network, or everything through its host? The
    /// members we get one with learn our address, and we theirs, so it takes
    /// both. Over Tor there's nothing to learn, and it's on from the start.
    pub fn allow_direct(&mut self, id: &RoomId, yes: bool) {
        let Some(net) = self.network_mut(id) else { return };
        net.tunnels.direct = yes;
        net.tunnels.talks.clear();
        net.sweep_tunnels();
        if !yes {
            self.tickets.retain(|_, t| t.id != *id);
        }
    }

    /// In a network over Tor: may members who allow the same learn our IP
    /// address, and we theirs? It's what a link that isn't over Tor takes.
    /// Turning it off cuts those there are.
    pub fn show_ip(&mut self, id: &RoomId, yes: bool) {
        let Some(net) = self.network_mut(id) else { return };
        if !net.over_tor || net.tunnels.show_ip == yes {
            return;
        }
        net.tunnels.show_ip = yes;
        net.tunnels.direct |= yes;
        net.tunnels.talks.clear();
        // Both ends say it when a tunnel starts, so new streams get new ones.
        net.tunnels.ends.values().for_each(|e| e.mux.retire());
        net.sweep_tunnels();
        self.tickets.retain(|_, t| t.id != *id);
    }

    /// Used up, whether it was any good or not.
    pub(super) fn take_ticket(
        &mut self,
        ticket: &[u8; 16],
        only: Option<RoomId>,
    ) -> Option<Ticket> {
        let t = self.tickets.remove(ticket)?;
        let ok = t.until > Instant::now()
            && only.is_none_or(|id| id == t.id)
            && self.network(&t.id)?.wants_direct(&t.who);
        ok.then_some(t)
    }
}

/// The other end said something about it.
pub(super) fn heard<A: App>(shared: &Shared<A>, id: RoomId, mux: &Arc<Mux>, msg: Direct) {
    let who = mux.who;
    let mut app = lock(shared);
    let Some(net) = app.node().network_mut(&id) else { return };
    let limit = net.reach_limit(&who);
    let wants = net.wants_direct_on(mux);
    match msg {
        Direct::Willing => {
            // Only the opener asks.
            if mux.opener() {
                return;
            }
            let first = net.my_pk() < who;
            let t = net.tunnels.talks.entry(who).or_insert_with(Talk::new);
            let now = Instant::now();
            // Both asked at once: one of the two questions counts, and the
            // other gets no answer.
            if t.busy(limit) && (t.stage != Stage::Asked || first) {
                return;
            }
            if !wants || now < t.open_at {
                return mux.say(Frame::Direct(Direct::Unwilling));
            }
            t.open_at = now + RETRY / 2;
            t.at(Stage::Offered);
            drop(app);
            tokio::spawn(offer(shared.clone(), id, mux.clone()));
        }
        Direct::Reach(reach) => {
            // Only once for each time we said yes.
            let expected = if mux.opener() { Stage::Asked } else { Stage::Offered };
            let Some(t) = net.tunnels.talks.get_mut(&who).filter(|t| t.stage == expected) else {
                return;
            };
            if !wants {
                t.at(Stage::Idle);
                return mux.say(Frame::Direct(Direct::Unwilling));
            }
            t.at(Stage::Dialing);
            let theirs = t.theirs.take();
            drop(app);
            tokio::spawn(reach_out(shared.clone(), id, mux.clone(), reach, theirs));
        }
        Direct::Unwilling => net.talk_over(&who, false),
    }
}

/// The other end is about to knock, or has started to.
pub(super) fn knocked<A: App>(shared: &Shared<A>, id: RoomId, mux: &Arc<Mux>, knock: Knock) {
    let mut app = lock(shared);
    let Some(net) = app.node().network_mut(&id) else { return };
    let wants = net.wants_direct(&mux.who) && net.may_knock_on(mux);
    let Some(t) = net.tunnels.talks.get_mut(&mux.who).filter(|_| wants) else { return };
    if !knock.answer {
        // For the `Reach` that follows.
        t.theirs = Some(knock);
        return;
    }
    if t.stage != Stage::Offered {
        return;
    }
    // Only once.
    let Some((spots, ticket)) = t.ours.take() else { return };
    drop(app);
    tokio::spawn(knock_back(shared.clone(), id, spots, ticket, knock));
}

/// They're knocking at our spots, and we at theirs. Only the ticket gets them
/// in.
pub(super) async fn knock_back<A: App>(
    shared: Shared<A>,
    id: RoomId,
    spots: Vec<Spot>,
    ticket: [u8; 16],
    knock: Knock,
) {
    let (transport, limit, shown) = {
        let mut app = lock(&shared);
        let node = app.node();
        let Some(net) = node.network(&id) else { return };
        let (limit, shown) = (net.knock_limit(), net.ip_shown());
        (node.transport.clone(), limit, shown)
    };
    let mut tries = JoinSet::new();
    for (spot, to) in pairs(&transport, spots, &knock, shown) {
        let transport = transport.clone();
        tries.spawn(async move {
            let shake = |s| async { transport.respond(Box::new(s)).await.ok() };
            let mut conn = spot.meet(to, shake).await?;
            match conn.reader.recv().await {
                Ok(WireMsg::DirectHello { ticket: t }) if t == ticket => Some((conn, to)),
                _ => None,
            }
        });
    }
    let all = async {
        while let Some(res) = tries.join_next().await {
            let Ok(Some((conn, to))) = res else { continue };
            let udp = knock.udp.map(|port| SocketAddr::new(to.ip(), port));
            let _ = admit(&shared, Some(id), ticket, conn, udp, true).await;
            return;
        }
    };
    let _ = tokio::time::timeout(limit, all).await;
}

/// Our spots, each with the one it should knock at.
fn pairs(
    transport: &Transport,
    spots: Vec<Spot>,
    knock: &Knock,
    shown: bool,
) -> Vec<(Spot, SocketAddr)> {
    let there = |s: &Spot| {
        let mut at = knock.at.iter().filter(|a| a.is_ipv4() == s.from.is_ipv4());
        at.next().copied().filter(|a| may_knock(transport, a, shown))
    };
    spots.into_iter().filter_map(|s| there(&s).map(|to| (s, to))).collect()
}

/// Tell them where we are.
async fn offer<A: App>(shared: Shared<A>, id: RoomId, mux: Arc<Mux>) {
    // Over Tor, the way between the host and us isn't one more onion service.
    let with_host = lock(&shared).node().network(&id).is_some_and(|n| n.with_host(&mux.who));
    let found = if with_host { Some((Vec::new(), None)) } else { whereabouts(&shared, id).await };
    let mut app = lock(&shared);
    let node = app.node();
    let (transport, udp_port) = (node.transport.clone(), node.udp_port);
    let Some(net) = node.network_mut(&id) else { return };
    let limit = net.reach_limit(&mux.who);
    let spots = if net.may_knock_on(&mux) && net.wants_direct(&mux.who) {
        transport.spots(net.tunnels.seen_at, net.ip_shown())
    } else {
        Vec::new()
    };
    let found = found.filter(|(addrs, _)| !addrs.is_empty() || !spots.is_empty());
    let (Some((addrs, onion_key)), true) = (found, net.wants_direct(&mux.who)) else {
        net.talk_over(&mux.who, false);
        return mux.say(Frame::Direct(Direct::Unwilling));
    };
    let mut ticket = [0u8; 16];
    OsRng.fill_bytes(&mut ticket);
    let knock = (!spots.is_empty()).then(|| Knock {
        answer: false,
        at: spots.iter().map(|s| s.seen).collect(),
        udp: udp_port,
    });
    if let Some(t) = net.tunnels.talks.get_mut(&mux.who) {
        t.at(Stage::Offered);
        t.ours = Some((spots, ticket));
    }
    let now = Instant::now();
    // One each.
    node.tickets.retain(|_, t| t.until > now && (t.id, t.who) != (id, mux.who));
    node.tickets.insert(ticket, Ticket { id, who: mux.who, until: now + 2 * limit });
    if let Some(knock) = knock {
        mux.say(Frame::Knock(knock));
    }
    mux.say(Frame::Direct(Direct::Reach(Reach { addrs, onion_key, ticket })));
}

pub(super) fn knocks(mux: &Mux) -> bool {
    mux.knocks.load(std::sync::atomic::Ordering::Relaxed)
}

/// Where we can be reached, and the key that takes over Tor.
async fn whereabouts<A: App>(
    shared: &Shared<A>,
    id: RoomId,
) -> Option<(Vec<String>, Option<[u8; 32]>)> {
    let transport = lock(shared).node().transport.clone();
    if !transport.is_tor() {
        let addrs = transport.addresses().await;
        return (!addrs.is_empty()).then_some((addrs, None));
    }
    let ours = |net: &Network| {
        let addr = format!("{}.onion:{}", net.onion.as_ref()?, tor::ONION_PORT);
        Some((vec![addr], net.onion_key.as_ref().map(|k| *k.bytes())))
    };
    if let Some(have) = lock(shared).node().network(&id).and_then(ours) {
        return Some(have);
    }
    let onion = transport.room_endpoint(true).await.ok()?.onion?;
    let mut app = lock(shared);
    let node = app.node();
    if node.network(&id)?.onion.is_some() {
        // Somebody else was faster.
        transport.release(onion.id);
    } else {
        serve_onion(shared, node, &id, onion);
    }
    ours(node.network(&id)?)
}

/// They told us where they are: try, and if it's no use, let them try.
pub(super) async fn reach_out<A: App>(
    shared: Shared<A>,
    id: RoomId,
    mux: Arc<Mux>,
    reach: Reach,
    knock: Option<Knock>,
) {
    let limit = lock(&shared).node().network(&id).map_or(REACH, |n| n.reach_limit(&mux.who));
    let started = Instant::now();
    let worked = dial(&shared, id, &mux, reach, knock, limit).await.is_some();
    if !worked {
        // Always as late: what's at those addresses is none of their business.
        tokio::time::sleep(limit.saturating_sub(started.elapsed())).await;
    }
    if let Some(net) = lock(&shared).node().network_mut(&id) {
        net.talk_over(&mux.who, worked);
    }
    match (worked, mux.opener()) {
        (true, _) => {}
        (false, true) => offer(shared, id, mux).await,
        (false, false) => mux.say(Frame::Direct(Direct::Unwilling)),
    }
}

/// Is this somewhere a member may send us? Only plain addresses: looking up a
/// name would tell others about it. And not this machine, unless that's where
/// our networks live anyway (as in tests), or what's plugged into it, unless
/// that's how we are connected.
pub(super) fn may_dial(transport: &Transport, addr: &str) -> bool {
    if transport.is_tor() {
        return addr.split_once(".onion:").is_some_and(|(id, port)| {
            id.len() == 56
                && id.bytes().all(|b| b.is_ascii_alphanumeric())
                && port.parse::<u16>().is_ok()
        });
    }
    let Ok(a) = addr.parse::<SocketAddr>() else { return false };
    may_connect(transport, &a)
}

/// The same for an address that isn't an onion service's.
fn may_connect(transport: &Transport, a: &SocketAddr) -> bool {
    let plugged = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    let ip = a.ip().to_canonical();
    let to_all = matches!(ip, IpAddr::V4(ip) if ip.is_broadcast());
    let home = || transport.at_home().parse().is_ok_and(|a: SocketAddr| plugged(a.ip()));
    a.port() != 0
        && !(ip.is_unspecified() || ip.is_multicast() || to_all)
        && (!ip.is_loopback() || transport.here_only())
        && (!plugged(ip) || home())
}

/// Knocking is for getting through routers, so only at public addresses. With
/// Tor only if our own may be seen (`shown`).
pub(super) fn may_knock(transport: &Transport, a: &SocketAddr, shown: bool) -> bool {
    (shown || !transport.is_tor())
        && may_connect(transport, a)
        && (transport.here_only() || is_public(a.ip()))
}

async fn dial<A: App>(
    shared: &Shared<A>,
    id: RoomId,
    mux: &Mux,
    reach: Reach,
    knock: Option<Knock>,
    limit: Duration,
) -> Option<()> {
    let (transport, udp_port, spots, with_host, knock_limit, over_tor, shown) = {
        let mut app = lock(shared);
        let node = app.node();
        let net = node.network(&id)?;
        let seen: Option<Ipv4Addr> = net.tunnels.seen_at;
        let knock = knock.is_some() && net.may_knock_on(mux);
        let spots = if knock { node.transport.spots(seen, net.ip_shown()) } else { Vec::new() };
        let with_host = net.with_host(&mux.who);
        let limit = net.knock_limit();
        let (over_tor, shown) = (net.over_tor, net.ip_shown());
        (node.transport.clone(), node.udp_port, spots, with_host, limit, over_tor, shown)
    };
    let mut tries: JoinSet<Option<(Conn, Option<SocketAddr>, bool)>> = JoinSet::new();
    let ours = knock.as_ref().map(|k| pairs(&transport, spots, k, shown)).unwrap_or_default();
    // What isn't over Tor is so much faster that it's worth a try alone.
    let wait = if over_tor && !ours.is_empty() { knock_limit } else { Duration::ZERO };
    let addrs = reach.addrs.into_iter().take(MAX_ADDRS);
    for addr in addrs.filter(|a| !with_host && may_dial(&transport, a)) {
        let (transport, key) = (transport.clone(), reach.onion_key);
        tries.spawn(async move {
            tokio::time::sleep(wait).await;
            let conn = transport.dial(&addr, key.as_ref()).await.ok()?;
            // Over Tor it isn't one, and there's no UDP.
            Some((conn, addr.parse().ok(), false))
        });
    }
    if let Some(knock) = knock {
        if !ours.is_empty() {
            let at = ours.iter().map(|(s, _)| s.seen).collect();
            mux.say(Frame::Knock(Knock { answer: true, at, udp: udp_port }));
        }
        for (spot, to) in ours {
            let transport = transport.clone();
            tries.spawn(async move {
                let shake = |s| async { transport.greet(Box::new(s)).await.ok() };
                let meet = tokio::time::timeout(knock_limit, spot.meet(to, shake));
                let udp = knock.udp.map(|port| SocketAddr::new(to.ip(), port));
                Some((meet.await.ok()??, udp, true))
            });
        }
    }
    let give_up = Instant::now() + limit;
    // The first that's really them. A private address may well be somebody
    // else's here.
    while let Ok(Some(res)) = tokio::time::timeout_at(give_up.into(), tries.join_next()).await {
        let Ok(Some((conn, at, knocked))) = res else { continue };
        let to = (mux.who, reach.ticket);
        if tunnel_over(shared, id, to, conn, at, knocked).await.is_some() {
            return Some(());
        }
    }
    None
}

async fn tunnel_over<A: App>(
    shared: &Shared<A>,
    id: RoomId,
    (who, ticket): ([u8; 32], [u8; 16]),
    conn: Conn,
    at: Option<SocketAddr>,
    knocked: bool,
) -> Option<()> {
    let Conn { reader, mut writer, secret, .. } = conn;
    writer.send(&WireMsg::DirectHello { ticket }).await.ok()?;
    let mux = {
        let mut app = lock(shared);
        let node = app.node();
        let mut tunnel = [0u8; 16];
        OsRng.fill_bytes(&mut tunnel);
        let udp = node.udp_out.clone().zip(at);
        let udp = udp.map(|(out, at)| UdpPath::new(secret.bytes(), true, Some(at), out));
        let path = udp.as_ref().map(|u| u.id);
        let net = node.nets.get_mut(&id).filter(|n| n.takes_direct(&who, knocked))?;
        let road = net.start_direct(shared, (who, tunnel), None, udp, knocked);
        net.tunnels.ping_direct();
        node.udp_index.extend(path.map(|p| (p, (id, Via::Direct(who, tunnel)))));
        let mux = road.mux.clone();
        tokio::spawn(run(reader, writer, road));
        mux
    };
    mux.settled().await.ok()
}

/// Someone came with a ticket. `udp_at`: where their UDP is, if we know before
/// they say. `knocked`: they came where only they could, not to our door.
/// Without a ticket that's good, they get the answer that everyone gets who has
/// no business here.
pub(crate) async fn admit<A: App>(
    shared: &Shared<A>,
    only: Option<RoomId>,
    ticket: [u8; 16],
    conn: Conn,
    udp_at: Option<SocketAddr>,
    knocked: bool,
) -> Result<(), SecureWriter> {
    let Conn { mut reader, writer, secret, .. } = conn;
    let (id, who, limit) = {
        let mut app = lock(shared);
        let node = app.node();
        let Some(t) = node.take_ticket(&ticket, only) else { return Err(writer) };
        if !knocked && node.network(&t.id).is_some_and(|n| n.with_host(&t.who)) {
            return Err(writer);
        }
        (t.id, t.who, node.network(&t.id).map(|n| n.patience()).unwrap_or(REACH))
    };
    let shared = shared.clone();
    tokio::spawn(async move {
        let first = tokio::time::timeout(limit, reader.recv()).await;
        let Ok(Ok(WireMsg::TunnelOpen { tunnel, data, .. })) = first else { return };
        let road = {
            let mut app = lock(&shared);
            let node = app.node();
            let udp = node.udp_out.clone();
            let udp = udp.map(|out| UdpPath::new(secret.bytes(), false, udp_at, out));
            let path = udp.as_ref().map(|u| u.id);
            let net = node.nets.get_mut(&id);
            let Some(net) = net.filter(|n| n.takes_direct(&who, knocked)) else { return };
            if data.len() > super::MAX_RECORD || net.tunnels.ends.contains_key(&(who, tunnel)) {
                return;
            }
            node.udp_index.extend(path.map(|p| (p, (id, Via::Direct(who, tunnel)))));
            net.start_direct(&shared, (who, tunnel), Some(data), udp, knocked)
        };
        let mux = road.mux.clone();
        let link = run(reader, writer, road);
        let settled = async {
            let worked = mux.settled().await.is_ok();
            if let Some(net) = lock(&shared).node().network_mut(&id) {
                net.talk_over(&who, worked);
            }
        };
        tokio::join!(link, settled);
    });
    Ok(())
}

/// What a direct link carries: one tunnel.
pub(super) struct Road {
    pub tunnel: [u8; 16],
    pub mux: Arc<Mux>,
    /// Where its records come out...
    pub lane: Lane,
    pub dgrams: dgram::Queue,
    /// ...and where they go in.
    pub inbox: mpsc::Sender<In>,
    pub ports: Arc<Ports>,
}

/// Moves the records of the one tunnel on this link, until either ends.
async fn run(mut reader: SecureReader, mut writer: SecureWriter, road: Road) {
    let Road { tunnel: ours, mux, lane, dgrams, inbox, ports } = road;
    let out = async {
        loop {
            let msg = tokio::select! {
                biased;
                Some(m) = dgrams.next() => m,
                m = lane.next() => m,
            };
            let last = matches!(*msg, WireMsg::TunnelClose { .. });
            if writer.send(&msg).await.is_err() || last {
                return writer.close().await;
            }
        }
    };
    let back = async {
        loop {
            // Waiting for the end's task is what slows down a sender that's
            // faster than we decrypt.
            match reader.recv().await {
                Ok(WireMsg::TunnelData { tunnel, data, .. }) if tunnel == ours => {
                    if inbox.send(In::Data(data)).await.is_err() {
                        break;
                    }
                }
                Ok(WireMsg::TunnelDgram { tunnel, life, data, .. }) if tunnel == ours => {
                    mux.on_dgram(&ports, life, &data);
                }
                Ok(WireMsg::TunnelClose { tunnel, reason, .. }) if tunnel == ours => {
                    let _ = inbox.send(In::Close(reason)).await;
                    break;
                }
                // Nothing else belongs here.
                _ => break,
            }
        }
        drop(inbox);
        reader.drain().await;
    };
    let over = async {
        mux.over().await;
        tokio::time::sleep(LINGER).await;
    };
    tokio::select! {
        _ = async { tokio::join!(out, back) } => {}
        () = over => {}
    }
    lane.shut();
    mux.end(Gone::Unreachable);
}
