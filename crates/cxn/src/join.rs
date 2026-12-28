//! Getting in: taking in connections and admitting members (host side),
//! joining (member side), and coming back after a broken connection.

use anyhow::{anyhow, bail, Context, Result};
use commx_core::chain::Chain;
use commx_core::crypto::{open_sealed, room_key_ctx, RoomKey};
use commx_core::identity::{verify, Identity};
use commx_core::invite::{password_key, password_proof, Invite};
use commx_core::room::{MemberInfo, MAX_GRACE_SECS, MAX_MEMBERS};
use commx_core::secmem::Locked;
use commx_core::text::clean;
use commx_core::wire::{channel_binding, resume_bytes, Caps, WireMsg};
use commx_core::RoomId;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::admit::JoinAuth;
use crate::app::{lock, pump, with, App, Event, PeerKind, Shared};
use crate::door::{Door, Pass};
use crate::link::{lanes, reader_loop, writer_task, Peer};
use crate::network::{Base, Network, Role};
use crate::supervise::{io_backoff, Panicked};
use crate::transport::{Conn, SecureReader, Transport};
use crate::udp::{UdpPath, Via};

const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection must say something this soon. Nobody has a reason to wait:
/// peers and browsers both speak first.
const FIRST_WORD: Duration = Duration::from_secs(3);
/// Tor delivers the first bytes a round trip or two after the connection.
const FIRST_WORD_TOR: Duration = Duration::from_secs(15);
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
        a = greet(&shared, &transport, stream, pass, only) => a,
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
            let res = crate::tunnel::direct::admit(
                shared,
                only,
                ticket,
                Conn { reader, writer, handshake_hash, secret },
            )
            .await;
            if let Err(mut writer) = res {
                let _ = writer.send(&deny("invite invalid, used or expired")).await;
            }
            return None;
        }
        // Password invite: prove who we are first, then take the proof.
        WireMsg::JoinHello { room_id, token } if only.is_none_or(|o| o == room_id) => {
            let hello =
                with(shared, None, |a| a.node().pw_hello(&room_id, &token, &handshake_hash))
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
                    let auth = JoinAuth::Password { token, proof };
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

    let conn = transport.dial(&invite.addr, invite.onion_key.as_ref()).await?;
    let (mut reader, mut writer) = (conn.reader, conn.writer);
    let hash = conn.handshake_hash;
    let member = MemberInfo { name: me.name.clone(), id: me.public() };
    let sig = me.sign(&channel_binding(&hash, "member"));
    let (token, room_id) = (invite.token, id);
    let first = match &pw_key {
        None => WireMsg::JoinReq { caps, room_id, token, member, sig },
        Some(key) => {
            // Nothing derived from the password leaves until the far end has
            // proven, on this very channel, that it is the invite's host.
            writer.send(&WireMsg::JoinHello { room_id, token }).await?;
            match recv(&mut reader).await.context("host didn't answer")? {
                WireMsg::HostProof { host, sig: host_sig }
                    if host.id == invite.host
                        && host_proven(&host.id.sign_pk, &hash, &host_sig) => {}
                WireMsg::HostProof { .. } => bail!("host failed identity proof"),
                WireMsg::JoinDenied { reason } => bail!("join denied: {}", clean(&reason)),
                _ => bail!("unexpected reply from host"),
            }
            let proof = password_proof(key, &hash);
            WireMsg::JoinReqPw { caps, room_id, token, member, sig, proof }
        }
    };
    writer.send(&first).await?;

    let mut reply = recv(&mut reader).await.context("host didn't answer")?;
    if matches!(reply, WireMsg::JoinWait) {
        on_wait();
        reply = tokio::time::timeout(APPROVAL_TIMEOUT + JOIN_TIMEOUT, reader.recv())
            .await
            .context("the host didn't answer the request")??;
    }
    let (caps, mut cfg, host, host_sig, epoch, sealed_key, members, next_seq, head) = match reply {
        WireMsg::JoinOk {
            caps,
            cfg,
            host,
            host_sig,
            epoch,
            sealed_key,
            members,
            next_seq,
            head,
        } => (caps, cfg, host, host_sig, epoch, sealed_key, members, next_seq, head),
        WireMsg::JoinDenied { reason } => bail!("join denied: {}", clean(&reason)),
        _ => bail!("unexpected reply from host"),
    };
    // The invite pins the host's keys; the signature pins them to this channel.
    if host.id != invite.host {
        bail!("host identity doesn't match the invite");
    }
    if !host_proven(&host.id.sign_pk, &hash, &host_sig) {
        bail!("host failed identity proof");
    }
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
    let host_udp = host_udp_addr(shared, &invite.addr).await;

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
        let udp = out.map(|out| UdpPath::new(conn.secret.bytes(), true, host_udp, out));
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
            net.dial = Some((invite.addr.clone(), key));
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
    let conn = transport.dial(&addr, onion_key.as_ref().map(|k| k.bytes())).await?;
    let (mut reader, mut writer) = (conn.reader, conn.writer);
    let sig = me.sign(&resume_bytes(&conn.handshake_hash, &id, next_seq));
    let member = me.public().sign_pk;
    writer.send(&WireMsg::Resume { room_id: id, member, next_seq, sig }).await?;
    match recv(&mut reader).await {
        Some(WireMsg::ResumeOk { host_sig })
            if host_proven(&host_pk, &conn.handshake_hash, &host_sig) => {}
        // Whoever said no hasn't proven to be the host: keep trying.
        _ => bail!("not let back in"),
    }
    let host_udp = host_udp_addr(shared, &addr).await;
    let (lanes, rxs) = lanes();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let conn_id = {
        let mut app = lock(shared);
        let node = app.node();
        let Some(net) = node.nets.get_mut(&id).filter(|n| n.lost.is_some()) else {
            return Ok(true);
        };
        let out = node.udp_out.clone();
        let udp = out.map(|out| UdpPath::new(conn.secret.bytes(), true, host_udp, out));
        let udp_id = udp.as_ref().map(|u| u.id);
        let peer = Peer::new(lanes, cancel_tx, udp);
        let conn_id = peer.conn;
        net.role = Role::Member { host: peer };
        net.lost = None;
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
