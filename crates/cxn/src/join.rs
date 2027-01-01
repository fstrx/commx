//! Getting in: taking in connections and admitting members (host side),
//! joining (member side), and coming back after a broken connection.

use anyhow::{anyhow, bail, Context, Result};
use commx_core::chain::Chain;
use commx_core::crypto::{open_sealed, room_key_ctx, RoomKey, Sealed};
use commx_core::identity::{verify, Identity};
use commx_core::invite::{password_key, password_proof, Invite};
use commx_core::room::{MemberInfo, RoomConfig, MAX_GRACE_SECS, MAX_MEMBERS};
use commx_core::secmem::Locked;
use commx_core::text::clean;
use commx_core::wire::{channel_binding, resume_bytes, Caps, WireMsg, KNOCKS};
use commx_core::RoomId;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::admit::JoinAuth;
use crate::app::{lock, pump, with, App, Event, PeerKind, Shared};
use crate::door::{Door, Pass};
use crate::link::{lanes, reader_loop, writer_task, Peer};
use crate::network::{Base, Network, Role};
use crate::router::is_public;
use crate::supervise::{io_backoff, Panicked};
use crate::transport::{Conn, SecureReader, SecureWriter, Transport, MAX_ADDRS};
use crate::tunnel::direct::Link;
use crate::udp::{UdpPath, Via};

const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection must say something this soon. Nobody has a reason to wait:
/// peers and browsers both speak first.
const FIRST_WORD: Duration = Duration::from_secs(3);
/// Tor delivers the first bytes a round trip or two after the connection.
const FIRST_WORD_TOR: Duration = Duration::from_secs(15);
/// For the public addresses in an invite, before trying private ones.
const HEAD_START: Duration = Duration::from_secs(1);
/// How long a joiner waits for the host to let them in by hand.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Take in connections on one listener. `only`: the one network this address
/// belongs to (Tor), if any.
pub(crate) async fn accept_loop<A: App>(
    shared: Shared<A>,
    listener: Arc<TcpListener>,
    only: Option<RoomId>,
) {
    let (door, transport) = {
        let mut app = lock(&shared);
        let node = app.node();
        (node.door.clone(), node.transport.clone())
    };
    loop {
        let Ok((stream, from)) = Transport::accept(&listener).await else {
            io_backoff().await;
            continue;
        };
        tokio::spawn(handle_inbound(
            shared.clone(),
            transport.clone(),
            stream,
            from,
            door.clone(),
            only,
        ));
    }
}

/// What an inbound connection turned out to be, once it's in.
struct Admitted {
    reader: SecureReader,
    cancel: oneshot::Receiver<()>,
    id: RoomId,
    member: [u8; 32],
    conn: u64,
}

/// Host side: someone dialed us.
async fn handle_inbound<A: App>(
    shared: Shared<A>,
    transport: Arc<Transport>,
    stream: TcpStream,
    from: IpAddr,
    door: Door,
    only: Option<RoomId>,
) {
    // Shed load instead of queueing unauthenticated strangers.
    let Some((pass, leave)) = door.enter(from) else { return };
    // An error only means our place was given back: we're in.
    let shown_out = async {
        if leave.await.is_err() {
            std::future::pending::<()>().await
        }
    };
    let admitted = tokio::select! {
        a = greet(&shared, &transport, stream, from, pass, only) => a,
        _ = shown_out => None,
    };
    if let Some(a) = admitted {
        let kind = PeerKind::Member(a.member);
        reader_loop(shared, a.reader, a.cancel, a.id, kind, a.conn).await;
    }
}

/// How someone wants in.
enum Hello {
    Join { auth: JoinAuth, member: MemberInfo, sig: Vec<u8>, caps: Caps },
    Resume { member: [u8; 32], next_seq: u64, sig: Vec<u8> },
}

async fn recv(r: &mut SecureReader) -> Option<WireMsg> {
    tokio::time::timeout(JOIN_TIMEOUT, r.recv()).await.ok()?.ok()
}

/// Everything from the first byte to membership.
async fn greet<A: App>(
    shared: &Shared<A>,
    transport: &Transport,
    stream: TcpStream,
    from: IpAddr,
    pass: Pass,
    only: Option<RoomId>,
) -> Option<Admitted> {
    let first = if transport.is_tor() { FIRST_WORD_TOR } else { FIRST_WORD };
    let mut b = [0u8; 4];
    match tokio::time::timeout(first, stream.peek(&mut b)).await {
        Ok(Ok(n)) if n > 0 => pass.spoke(),
        _ => return None,
    }
    let stream = A::screen(shared, stream).await?;
    let Conn { mut reader, mut writer, handshake_hash, secret } =
        transport.respond(stream).await.ok()?;

    let deny = |reason: &str| WireMsg::JoinDenied { reason: reason.to_string() };
    let internal = |Panicked| "internal error".to_string();
    let (id, hello) = match recv(&mut reader).await? {
        WireMsg::JoinReq { caps, room_id, token, member, sig } => {
            (room_id, Hello::Join { auth: JoinAuth::Token(token), member, sig, caps })
        }
        WireMsg::Resume { room_id, member, next_seq, sig } => {
            (room_id, Hello::Resume { member, next_seq, sig })
        }
        // A member we told where we are.
        WireMsg::DirectHello { ticket } => {
            let conn = Conn { reader, writer, handshake_hash, secret };
            let link = Link { conn, udp: None, knocked: false, quic: None };
            let res = crate::tunnel::direct::admit(shared, only, ticket, link).await;
            if let Err(mut writer) = res {
                let _ = writer.send(&deny("invite invalid, used or expired")).await;
            }
            return None;
        }
        // Password invite: prove who we are first, then take the proof.
        WireMsg::JoinHello { room_id, token } if only.is_none_or(|o| o == room_id) => {
            let hello =
                with(shared, None, |a| a.node().pw_hello(&room_id, &token, &handshake_hash, from))
                    .map_err(internal)
                    .and_then(|r| r);
            let failed = hello.is_err();
            let reply = hello.unwrap_or_else(|reason| deny(&reason));
            if writer.send(&reply).await.is_err() || failed {
                return None;
            }
            match recv(&mut reader).await? {
                WireMsg::JoinReqPw { caps, room_id: r, token: t, member, sig, proof }
                    if r == room_id && t == token =>
                {
                    let auth = JoinAuth::Password { token, proof, from };
                    (room_id, Hello::Join { auth, member, sig, caps })
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    // An address only leads to its own network. Asking for another one there
    // gets the same answer as a made-up invite.
    if only.is_some_and(|o| o != id) {
        let _ = writer.send(&deny("invite invalid, used or expired")).await;
        return None;
    }

    // Networks that let people in by hand.
    let mut pass = Some(pass);
    if let Hello::Join { auth, member, sig, .. } = &hello {
        let asked = with(shared, None, |a| {
            a.node().check_join(&id, auth, member, sig, &handshake_hash)?;
            a.node().ask_approval(&id, member)
        })
        .map_err(internal)
        .and_then(|r| r);
        match asked {
            Ok(None) => {}
            Ok(Some(answer)) => {
                // There's a separate limit on how many may wait.
                pass = None;
                writer.send(&WireMsg::JoinWait).await.ok()?;
                let said = tokio::select! {
                    a = tokio::time::timeout(APPROVAL_TIMEOUT, answer) => a,
                    // They hung up (or won't wait): don't let in a ghost.
                    _ = reader.recv() => return None,
                };
                if !matches!(said, Ok(Ok(true))) {
                    let _ = writer.send(&deny("the host didn't let you in")).await;
                    return None;
                }
            }
            Err(reason) => {
                let _ = writer.send(&deny(&reason)).await;
                return None;
            }
        }
    }

    let (lanes, rxs) = lanes();
    let tx = lanes.ctl();
    let (cancel_tx, cancel) = oneshot::channel();
    let member = match &hello {
        Hello::Join { member, .. } => member.id.sign_pk,
        Hello::Resume { member, .. } => *member,
    };
    let admitted = with(shared, Some(&id), |a| {
        let node = a.node();
        let udp = node.udp_out.clone().map(|out| UdpPath::new(secret.bytes(), false, None, out));
        let udp_id = udp.as_ref().map(|u| u.id);
        let mut peer = Peer::new(lanes, cancel_tx, udp);
        let conn = peer.conn;
        match hello {
            Hello::Join { auth, member, sig, caps } => {
                peer.features = caps.features;
                node.admit(&id, &auth, member, &sig, &handshake_hash, peer)?
            }
            Hello::Resume { member, next_seq, sig } => {
                node.resume_member(&id, (member, next_seq, &sig), &handshake_hash, peer)?
            }
        }
        if let Some(path) = udp_id {
            node.udp_index.insert(path, (id, Via::Link(PeerKind::Member(member))));
        }
        Ok(conn)
    })
    .map_err(internal)
    .and_then(|r| r);
    if let Err(reason) = &admitted {
        let _ = tx.try_send(Arc::new(deny(reason)));
    }
    if let (Ok(_), IpAddr::V4(ip), true) = (&admitted, from, is_public(from)) {
        let mut app = lock(shared);
        let knows = |n: &Network| n.tunnels.can(&member, KNOCKS);
        if app.node().network(&id).is_some_and(knows) {
            let _ = tx.try_send(Arc::new(WireMsg::SeenAt { ip }));
        }
    }
    drop((tx, pass));
    tokio::spawn(writer_task(rxs, writer));
    admitted.ok().map(|conn| Admitted { reader, cancel, id, member, conn })
}

/// The far end's proof that it is this host, on this very channel.
fn host_proven(host_pk: &[u8; 32], handshake_hash: &[u8], sig: &[u8]) -> bool {
    verify(host_pk, &channel_binding(handshake_hash, "host"), sig)
}

/// Where the host's UDP socket is: its TCP address. Resolved only when the UDP
/// fast path is actually on: in Tor mode the system resolver must never see
/// the address (a cleartext DNS query for a network's onion would link its
/// members' IPs to it).
async fn host_udp_addr<A: App>(shared: &Shared<A>, addr: &str) -> Option<SocketAddr> {
    let udp_enabled = {
        let mut app = lock(shared);
        let node = app.node();
        node.udp_out.is_some() && !node.transport.is_tor()
    };
    if !should_resolve_for_udp(addr, udp_enabled) {
        return None;
    }
    tokio::net::lookup_host(addr).await.ok()?.next()
}

/// Calls to every address that may lead to the host, all at once.
struct Calls {
    tries: JoinSet<(Result<Conn>, String)>,
    failed: Option<anyhow::Error>,
}

impl Calls {
    /// `addrs`: one or several, separated by commas.
    fn to(transport: &Arc<Transport>, addrs: &str, onion_key: Option<[u8; 32]>) -> Self {
        let addrs: Vec<&str> = addrs.split(',').take(MAX_ADDRS).collect();
        let private = |a: &str| a.parse::<SocketAddr>().is_ok_and(|a| !is_public(a.ip()));
        let any_public = addrs.iter().any(|a| !private(a));
        let mut tries = JoinSet::new();
        for addr in addrs {
            let (transport, addr, key) = (transport.clone(), addr.to_string(), onion_key);
            // Whoever has a private address here may not be the host: don't
            // tell them our name if the host answers at a public one.
            let wait = any_public && private(&addr);
            tries.spawn(async move {
                if wait {
                    tokio::time::sleep(HEAD_START).await;
                }
                (transport.dial(&addr, key.as_ref()).await, addr)
            });
        }
        Self { tries, failed: None }
    }

    /// The next one that was answered, by whomever.
    async fn next(&mut self) -> Option<(Conn, String)> {
        while let Some(res) = self.tries.join_next().await {
            match res {
                Ok((Ok(conn), addr)) => return Some((conn, addr)),
                Ok((Err(e), _)) => self.failed = self.failed.take().or(Some(e)),
                Err(_) => {}
            }
        }
        None
    }

    /// Why there was nobody.
    fn why(&mut self) -> anyhow::Error {
        self.failed.take().unwrap_or_else(|| anyhow!("no answer that was the host's"))
    }
}

/// The same addresses, with the one that worked in front.
fn first(addrs: &str, used: &str) -> String {
    let others = addrs.split(',').filter(|a| *a != used);
    std::iter::once(used).chain(others).collect::<Vec<_>>().join(",")
}

/// Why we didn't get in.
enum Miss {
    /// That's the host's answer. Asking again at another address of theirs
    /// would only be a second question.
    Host(anyhow::Error),
    /// Whoever it was, they didn't prove to be the host.
    Someone(anyhow::Error),
}

struct Joined {
    caps: Caps,
    cfg: RoomConfig,
    host: MemberInfo,
    epoch: u32,
    sealed_key: Sealed,
    members: Vec<MemberInfo>,
    next_seq: u64,
    head: [u8; 32],
}

struct Welcome {
    reader: SecureReader,
    writer: SecureWriter,
    secret: Locked<32>,
    reply: Joined,
}

/// Ask whoever answered to let us in. Only the host the invite names can.
async fn ask_to_join(
    conn: Conn,
    me: &Identity,
    invite: &Invite,
    caps: Caps,
    pw_key: Option<&[u8; 32]>,
    on_wait: &impl Fn(),
) -> std::result::Result<Welcome, Miss> {
    let someone = |e: &str| Miss::Someone(anyhow!("{e}"));
    let denied = |reason: String| anyhow!("join denied: {}", clean(&reason));
    let Conn { mut reader, mut writer, handshake_hash: hash, secret } = conn;
    let member = MemberInfo { name: me.name.clone(), id: me.public() };
    let sig = me.sign(&channel_binding(&hash, "member"));
    let (token, room_id) = (invite.token, invite.room_id);
    let is_host = |host: &MemberInfo, sig: &[u8]| {
        host.id == invite.host && host_proven(&host.id.sign_pk, &hash, sig)
    };
    let mut proven = false;
    let first = match pw_key {
        None => WireMsg::JoinReq { caps, room_id, token, member, sig },
        Some(key) => {
            // Nothing derived from the password leaves until the far end has
            // proven, on this very channel, that it is the invite's host.
            let hello = WireMsg::JoinHello { room_id, token };
            writer.send(&hello).await.map_err(|e| Miss::Someone(e.into()))?;
            match recv(&mut reader).await {
                Some(WireMsg::HostProof { host, sig }) if is_host(&host, &sig) => proven = true,
                Some(WireMsg::HostProof { .. }) => {
                    return Err(someone("host failed identity proof"))
                }
                Some(WireMsg::JoinDenied { reason }) => return Err(Miss::Someone(denied(reason))),
                Some(_) => return Err(someone("unexpected reply from host")),
                None => return Err(someone("host didn't answer")),
            }
            let proof = password_proof(key, &hash);
            WireMsg::JoinReqPw { caps, room_id, token, member, sig, proof }
        }
    };
    // Once the password is checked, or a person was asked, the answer stands.
    let miss = |last: bool, e| if last { Miss::Host(e) } else { Miss::Someone(e) };
    writer.send(&first).await.map_err(|e| miss(proven, e.into()))?;

    let mut reply = recv(&mut reader).await;
    if matches!(reply, Some(WireMsg::JoinWait)) {
        on_wait();
        proven = true;
        let limit = APPROVAL_TIMEOUT + JOIN_TIMEOUT;
        reply = match tokio::time::timeout(limit, reader.recv()).await {
            Ok(res) => Some(res.map_err(Miss::Host)?),
            Err(_) => return Err(Miss::Host(anyhow!("the host didn't answer the request"))),
        };
    }
    match reply {
        // The invite pins the host's keys; the signature pins them to this
        // channel.
        Some(WireMsg::JoinOk { host, .. }) if host.id != invite.host => {
            Err(miss(proven, anyhow!("host identity doesn't match the invite")))
        }
        Some(WireMsg::JoinOk { host, host_sig, .. }) if !is_host(&host, &host_sig) => {
            Err(miss(proven, anyhow!("host failed identity proof")))
        }
        Some(WireMsg::JoinOk {
            caps,
            cfg,
            host,
            epoch,
            sealed_key,
            members,
            next_seq,
            head,
            ..
        }) => {
            let reply = Joined { caps, cfg, host, epoch, sealed_key, members, next_seq, head };
            Ok(Welcome { reader, writer, secret, reply })
        }
        Some(WireMsg::JoinDenied { reason }) => Err(miss(proven, denied(reason))),
        Some(_) => Err(miss(proven, anyhow!("unexpected reply from host"))),
        None => Err(miss(proven, anyhow!("host didn't answer"))),
    }
}

/// Member side: dial the host an invite names and join its network as `me`.
/// `on_wait` is called if that takes the host's decision.
pub async fn join<A: App>(
    shared: &Shared<A>,
    me: Arc<Identity>,
    invite: Invite,
    password: Option<&str>,
    on_wait: impl Fn(),
) -> Result<RoomId> {
    let id = invite.room_id;
    let (transport, wipes, caps) = {
        let mut app = lock(shared);
        let node = app.node();
        if node.nets.contains_key(&id) {
            bail!("already in that room");
        }
        (node.transport.clone(), node.wipes, node.caps())
    };
    if invite.host == me.public() {
        bail!("that's your own invite");
    }
    // Derive before dialing, so the host isn't kept waiting on Argon2.
    let pw_key = match (invite.password, password) {
        (false, _) => None,
        (true, None) => bail!("that invite needs a password"),
        (true, Some(pw)) => {
            let (pw, token) = (Zeroizing::new(pw.to_string()), invite.token);
            Some(tokio::task::spawn_blocking(move || password_key(&pw, &id, &token)).await??)
        }
    };

    let mut calls = Calls::to(&transport, &invite.addr, invite.onion_key);
    let mut failed = None;
    let (welcome, used) = loop {
        let Some((conn, addr)) = calls.next().await else {
            return Err(failed.unwrap_or_else(|| calls.why()));
        };
        match ask_to_join(conn, &me, &invite, caps, pw_key.as_deref(), &on_wait).await {
            Ok(w) => break (w, addr),
            Err(Miss::Host(e)) => return Err(e),
            // Perhaps not the host at all, but somebody else at a private
            // address that's also in use here.
            Err(Miss::Someone(e)) => failed = failed.or(Some(e)),
        }
    };
    drop(calls);
    let Welcome { reader, writer, secret, reply } = welcome;
    let Joined { caps, mut cfg, host, epoch, sealed_key, members, next_seq, head } = reply;
    // A host could otherwise switch our kill switch off with a huge number.
    if cfg.grace_secs > MAX_GRACE_SECS {
        bail!("the room's grace window is too long to be a kill switch ({}s)", cfg.grace_secs);
    }
    if members.len() > MAX_MEMBERS {
        bail!("the room is too big");
    }
    let key = RoomKey::from_bytes(
        &open_sealed(&me, &sealed_key, &room_key_ctx(&id, epoch))
            .map_err(|_| anyhow!("can't open room key"))?,
    )?;
    let host_udp = host_udp_addr(shared, &used).await;

    // Settings are signed as the host sent them...
    let chain = Chain::resume(id, host.id.sign_pk, &cfg, next_seq, head);
    // ...and scrubbed for display, like everything else it told us.
    let scrub = |m: MemberInfo| MemberInfo { name: clean(&m.name), id: m.id };
    cfg.name = clean(&cfg.name);

    let (lanes, rxs) = lanes();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let conn_id = {
        let mut app = lock(shared);
        let node = app.node();
        // Joining took a while: look again.
        if node.wipes != wipes {
            bail!("cancelled: you nuked everything");
        }
        if node.nets.contains_key(&id) {
            bail!("already in that room");
        }
        let out = node.udp_out.clone();
        let udp = out.map(|out| UdpPath::new(secret.bytes(), true, host_udp, out));
        if let Some(u) = &udp {
            node.udp_index.insert(u.id, (id, Via::Link(PeerKind::Host)));
        }
        let peer = Peer::new(lanes, cancel_tx, udp);
        let conn_id = peer.conn;
        let mut net = Network::new(Base {
            cfg,
            me,
            host: scrub(host),
            members: members.into_iter().map(scrub).collect(),
            key,
            epoch,
            chain,
            role: Role::Member { host: peer },
            addr: String::new(),
            over_tor: transport.is_tor(),
        });
        net.tunnels.features.insert(net.host.id.sign_pk, caps.features);
        if net.cfg.resume {
            let key = invite.onion_key.map(|k| Locked::from_bytes(&k));
            net.dial = Some((first(&invite.addr, &used), key));
        }
        net.tell(Event::Entered);
        node.nets.insert(id, net);
        pump(&mut *app);
        conn_id
    };
    tokio::spawn(writer_task(rxs, writer));
    tokio::spawn(reader_loop(shared.clone(), reader, cancel_rx, id, PeerKind::Host, conn_id));
    Ok(id)
}

/// Member: keep trying to get back to the host until it works or the network
/// is gone. The ticker ends it when the grace window is over.
pub(crate) async fn reconnect<A: App>(shared: Shared<A>, id: RoomId) {
    let mut pause = Duration::from_millis(500);
    while !try_resume(&shared, id).await.unwrap_or(false) {
        let waiting = lock(&shared).node().nets.get(&id).is_some_and(|n| n.lost.is_some());
        if !waiting {
            return;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(5));
    }
}

/// One attempt. `Ok(true)` when there's nothing left to do.
async fn try_resume<A: App>(shared: &Shared<A>, id: RoomId) -> Result<bool> {
    let (transport, addr, onion_key, me, host_pk, next_seq) = {
        let mut app = lock(shared);
        let node = app.node();
        let Some(net) = node.nets.get(&id).filter(|n| n.lost.is_some()) else {
            return Ok(true);
        };
        let (addr, key) = net.dial.as_ref().context("no address")?;
        let key = key.as_ref().map(|k| Locked::<32>::from_bytes(k.bytes()));
        let (me, host_pk) = (net.me.clone(), net.chain.host_pk);
        (node.transport.clone(), addr.clone(), key, me, host_pk, net.chain.next_seq)
    };
    let mut calls = Calls::to(&transport, &addr, onion_key.as_ref().map(|k| *k.bytes()));
    let (reader, writer, secret, used) = loop {
        let Some((conn, used)) = calls.next().await else { return Err(calls.why()) };
        let (mut reader, mut writer) = (conn.reader, conn.writer);
        let sig = me.sign(&resume_bytes(&conn.handshake_hash, &id, next_seq));
        let member = me.public().sign_pk;
        if writer.send(&WireMsg::Resume { room_id: id, member, next_seq, sig }).await.is_err() {
            continue;
        }
        match recv(&mut reader).await {
            Some(WireMsg::ResumeOk { host_sig })
                if host_proven(&host_pk, &conn.handshake_hash, &host_sig) =>
            {
                break (reader, writer, conn.secret, used)
            }
            // Whoever said no hasn't proven to be the host: keep trying.
            _ => {}
        }
    };
    drop(calls);
    let host_udp = host_udp_addr(shared, &used).await;
    let (lanes, rxs) = lanes();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let conn_id = {
        let mut app = lock(shared);
        let node = app.node();
        let Some(net) = node.nets.get_mut(&id).filter(|n| n.lost.is_some()) else {
            return Ok(true);
        };
        let out = node.udp_out.clone();
        let udp = out.map(|out| UdpPath::new(secret.bytes(), true, host_udp, out));
        let udp_id = udp.as_ref().map(|u| u.id);
        let peer = Peer::new(lanes, cancel_tx, udp);
        let conn_id = peer.conn;
        net.role = Role::Member { host: peer };
        net.lost = None;
        if let Some((addr, _)) = &mut net.dial {
            *addr = first(addr, &used);
        }
        // We may be somewhere else now. The host will say.
        net.tunnels.seen_at = None;
        // If Tor was restarted meanwhile, our own onion service is gone.
        net.listener = None;
        if let Some(onion) = net.onion.take() {
            node.transport.release(onion);
        }
        net.sweep_tunnels();
        net.tell(Event::Reconnected);
        if let Some(path) = udp_id {
            node.udp_index.insert(path, (id, Via::Link(PeerKind::Host)));
        }
        pump(&mut *app);
        conn_id
    };
    tokio::spawn(writer_task(rxs, writer));
    tokio::spawn(reader_loop(shared.clone(), reader, cancel_rx, id, PeerKind::Host, conn_id));
    Ok(true)
}

/// May `addr` be handed to the OS resolver for the UDP fast path? Never in
/// Tor mode, and never for an onion name, whatever the mode.
fn should_resolve_for_udp(addr: &str, udp_enabled: bool) -> bool {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h).trim_end_matches('.');
    udp_enabled && !host.to_ascii_lowercase().ends_with(".onion")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_addresses_never_reach_the_system_resolver() {
        let onion = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion:4700";
        assert!(!should_resolve_for_udp(onion, false), "tor mode");
        assert!(!should_resolve_for_udp(onion, true), "onion name, even if udp somehow on");
        assert!(!should_resolve_for_udp("ABC.ONION.:4700", true), "case / trailing dot");
        assert!(should_resolve_for_udp("192.168.1.5:4700", true));
        assert!(!should_resolve_for_udp("192.168.1.5:4700", false), "--no-udp");
    }
}
