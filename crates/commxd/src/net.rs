//! Connection tasks: inbound joins (host side), outbound joins (member side),
//! coming back after a broken connection, and file transfers.

use anyhow::{anyhow, bail, Context, Result};
use commx_core::chain::{chunk_aad, Chain, FileMeta, FILE_CHUNK, MAX_FILE_SIZE};
use commx_core::crypto::{aead_encrypt, open_sealed, room_key_ctx, RoomKey};
use commx_core::identity::verify;
use commx_core::invite::{password_key, password_proof, Invite};
use commx_core::ipc::IpcEvent;
use commx_core::room::{MemberInfo, MAX_GRACE_SECS, MAX_MEMBERS};
use commx_core::secmem::Locked;
use commx_core::text::{clean, safe_file_name};
use commx_core::wire::{channel_binding, resume_bytes, Caps, WireMsg};
use commx_core::{photo, RoomId};
use rand::{rngs::OsRng, RngCore};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::admit::JoinAuth;
use crate::files::{hash_file, FileState};
use crate::state::{
    human_size, lock, Followup, Lanes, Outgoing, Peer, PeerKind, Role, Room, RoomBase, Shared,
    BULK_QUEUE, MEDIA_QUEUE, PEER_QUEUE,
};
use crate::udp::UdpPath;
use crate::web::WebServe;
use cxn::door::{Door, Pass};
use cxn::supervise::contain;
use cxn::transport::{Conn, SecureReader, SecureWriter, SendError, Transport};

const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
/// A connection must say something this soon. Nobody has a reason to wait:
/// peers and browsers both speak first.
const FIRST_WORD: Duration = Duration::from_secs(3);
/// Tor delivers the first bytes a round trip or two after the connection.
const FIRST_WORD_TOR: Duration = Duration::from_secs(15);
/// How long a joiner waits for the host to let them in by hand.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Longest one frame may take to leave. A peer that stopped reading is gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Receiving halves for the writer: (control, media, bulk).
type LaneRx = (mpsc::Receiver<Outgoing>, mpsc::Receiver<Outgoing>, mpsc::Receiver<Outgoing>);

/// The three lanes of one connection: senders for the Peer, receivers for the writer.
fn lanes() -> (Lanes, LaneRx) {
    let (ctl, ctl_rx) = mpsc::channel(PEER_QUEUE);
    let (bulk, bulk_rx) = mpsc::channel(BULK_QUEUE);
    let (media, media_rx) = mpsc::channel(MEDIA_QUEUE);
    (Lanes { ctl, bulk, media }, (ctl_rx, media_rx, bulk_rx))
}

/// Control frames first, then voice, then file chunks.
async fn writer_task((mut ctl, mut media, mut bulk): LaneRx, mut w: SecureWriter) {
    loop {
        let msg = tokio::select! {
            biased;
            m = ctl.recv() => match m {
                Some(m) => m,
                None => break,
            },
            Some(m) = media.recv() => m,
            Some(m) = bulk.recv() => m,
        };
        match tokio::time::timeout(WRITE_TIMEOUT, w.send(&msg)).await {
            Ok(Ok(())) => {}
            // Our own limits should have caught this one long before. Losing
            // it is better than losing everyone it was meant for.
            Ok(Err(SendError::TooLarge)) => {
                eprintln!("commxd: dropped a message too large to send")
            }
            Ok(Err(SendError::Broken(_))) | Err(_) => break,
        }
    }
}

/// Longest a relay waits on slow receivers before giving up on them for this
/// file, so the sender isn't starved into a heartbeat timeout.
const RELAY_WAIT: Duration = Duration::from_secs(5);

/// Hand a chunk to everyone at once. Returns who couldn't take it in time.
async fn relay(
    targets: Vec<([u8; 32], mpsc::Sender<Outgoing>)>,
    msg: Outgoing,
    wait: Duration,
) -> Vec<[u8; 32]> {
    let mut slow = tokio::task::JoinSet::new();
    for (pk, tx) in targets {
        // Usually there's room; only wait for those without.
        if let Err(mpsc::error::TrySendError::Full(m)) = tx.try_send(msg.clone()) {
            slow.spawn(async move {
                let late = tokio::time::timeout(wait, tx.send(m)).await.is_err();
                late.then_some(pk)
            });
        }
    }
    let mut out = Vec::new();
    while let Some(r) = slow.join_next().await {
        out.extend(r.ok().flatten());
    }
    out
}

async fn run_followup(shared: &Shared, room_id: RoomId, kind: PeerKind, fu: Followup) {
    let file_id = fu.file_id;
    if let (Some(fid), Some(job)) = (file_id, fu.store) {
        let res = tokio::task::spawn_blocking(move || job.run()).await;
        let res = res.map_err(anyhow::Error::from).and_then(|r| r);
        let reader = {
            let mut d = lock(shared);
            let ev = d.events.clone();
            d.rooms.get_mut(&room_id).and_then(|r| r.chunk_stored(&ev, fid, res))
        };
        if let Some(reader) = reader {
            let shared = shared.clone();
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || reader.verify()).await;
                let res = res.map_err(anyhow::Error::from).and_then(|r| r);
                lock(&shared).file_verified(room_id, fid, res);
            });
        }
    }
    if let (Some(fid), Some(msg)) = (file_id, fu.chunk) {
        let slow = relay(fu.forward, msg, RELAY_WAIT).await;
        let mut d = lock(shared);
        let ev = d.events.clone();
        if let Some(room) = d.rooms.get_mut(&room_id) {
            // We were the slow part, not them.
            room.touch(kind);
            slow.into_iter().for_each(|pk| room.skip_file(&ev, fid, pk));
        }
    }
}

async fn reader_loop(
    shared: Shared,
    mut r: SecureReader,
    mut cancel: oneshot::Receiver<()>,
    room_id: RoomId,
    kind: PeerKind,
    conn: u64,
) {
    loop {
        tokio::select! {
            // Fires when the Peer is dropped (room nuked / member removed).
            _ = &mut cancel => return,
            res = r.recv() => match res {
                Ok(msg) => {
                    // Fault boundary: whatever a peer sends, a panic while
                    // handling it costs at most this room, never the daemon.
                    let fu = {
                        let mut d = lock(&shared);
                        match contain(|| d.on_wire(room_id, kind, msg)) {
                            Ok(fu) => fu,
                            Err(()) => {
                                d.contained_fault(&room_id);
                                return;
                            }
                        }
                    };
                    run_followup(&shared, room_id, kind, fu).await;
                }
                Err(_) => {
                    let mut d = lock(&shared);
                    if contain(|| d.connection_lost(room_id, kind, conn)).is_err() {
                        d.contained_fault(&room_id);
                    }
                    return;
                }
            },
        }
    }
}

/// Take in connections on one listener. `only`: see [`handle_inbound`].
pub async fn accept_loop(
    shared: Shared,
    transport: Arc<Transport>,
    listener: Arc<tokio::net::TcpListener>,
    only: Option<RoomId>,
) {
    let (door, web) = {
        let d = lock(&shared);
        (d.door.clone(), d.web_files.clone())
    };
    loop {
        let Ok((stream, from)) = Transport::accept(&listener).await else {
            cxn::supervise::io_backoff().await;
            continue;
        };
        tokio::spawn(handle_inbound(
            shared.clone(),
            transport.clone(),
            stream,
            from,
            door.clone(),
            web.clone(),
            only,
        ));
    }
}

/// What an inbound connection turned out to be, once it's in.
struct Admitted {
    reader: SecureReader,
    cancel: oneshot::Receiver<()>,
    room_id: RoomId,
    member: [u8; 32],
    conn: u64,
}

/// Host side: someone dialed us.
///
/// `only`: the one room this address belongs to (Tor), if any.
pub async fn handle_inbound(
    shared: Shared,
    transport: Arc<Transport>,
    stream: TcpStream,
    from: IpAddr,
    door: Door,
    web: Arc<Option<WebServe>>,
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
        a = greet(&shared, &transport, stream, pass, web, only) => a,
        _ = shown_out => None,
    };
    if let Some(a) = admitted {
        let kind = PeerKind::Member(a.member);
        reader_loop(shared, a.reader, a.cancel, a.room_id, kind, a.conn).await;
    }
}

/// How someone wants in.
enum Hello {
    Join { auth: JoinAuth, member: MemberInfo, sig: Vec<u8> },
    Resume { member: [u8; 32], next_seq: u64, sig: Vec<u8> },
}

async fn recv(r: &mut SecureReader) -> Option<WireMsg> {
    tokio::time::timeout(JOIN_TIMEOUT, r.recv()).await.ok()?.ok()
}

/// Everything from the first byte to membership.
async fn greet(
    shared: &Shared,
    transport: &Arc<Transport>,
    stream: TcpStream,
    pass: Pass,
    web: Arc<Option<WebServe>>,
    only: Option<RoomId>,
) -> Option<Admitted> {
    let first = if transport.is_tor() { FIRST_WORD_TOR } else { FIRST_WORD };
    let mut b = [0u8; 4];
    match tokio::time::timeout(first, stream.peek(&mut b)).await {
        Ok(Ok(n)) if n > 0 => pass.spoke(),
        _ => return None,
    }
    // Browsers speak HTTP (or TLS) first: serve the client, or bridge a
    // WebSocket into the same peer path below. Peers speak Noise directly.
    let conn = match web.as_ref() {
        Some(w) => match crate::web::sniff(&stream).await {
            crate::web::Sniff::Peer => transport.respond(stream).await,
            kind => {
                let ws = crate::web::serve(stream, kind, w).await.ok()??;
                transport.respond_boxed(Box::new(ws)).await
            }
        },
        None => transport.respond(stream).await,
    };
    let Conn { mut reader, mut writer, handshake_hash, secret } = conn.ok()?;

    let deny = |reason: &str| WireMsg::JoinDenied { reason: reason.to_string() };
    let (room_id, hello) = match recv(&mut reader).await? {
        WireMsg::JoinReq { room_id, token, member, sig, .. } => {
            (room_id, Hello::Join { auth: JoinAuth::Token(token), member, sig })
        }
        WireMsg::Resume { room_id, member, next_seq, sig } => {
            (room_id, Hello::Resume { member, next_seq, sig })
        }
        // Password invite: prove who we are first, then take the proof.
        WireMsg::JoinHello { room_id, token } if only.is_none_or(|o| o == room_id) => {
            let hello = contain(|| lock(shared).pw_hello(&room_id, &token, &handshake_hash))
                .unwrap_or_else(|()| Err("internal error".into()));
            let failed = hello.is_err();
            let reply = hello.unwrap_or_else(|reason| deny(&reason));
            if writer.send(&reply).await.is_err() || failed {
                return None;
            }
            match recv(&mut reader).await? {
                WireMsg::JoinReqPw { room_id: r, token: t, member, sig, proof, .. }
                    if r == room_id && t == token =>
                {
                    let auth = JoinAuth::Password { token, proof };
                    (room_id, Hello::Join { auth, member, sig })
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    // An address only leads to its own room. Asking for another one there
    // gets the same answer as a made-up invite.
    if only.is_some_and(|o| o != room_id) {
        let _ = writer.send(&deny("invite invalid, used or expired")).await;
        return None;
    }

    // Rooms that let people in by hand.
    let mut pass = Some(pass);
    if let Hello::Join { auth, member, sig } = &hello {
        let asked = contain(|| {
            let mut d = lock(shared);
            d.check_join(&room_id, auth, member, sig, &handshake_hash)?;
            d.ask_approval(&room_id, member)
        })
        .unwrap_or_else(|()| Err("internal error".into()));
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
    let tx = lanes.ctl.clone();
    let (cancel_tx, cancel) = oneshot::channel();
    let member = match &hello {
        Hello::Join { member, .. } => member.id.sign_pk,
        Hello::Resume { member, .. } => *member,
    };
    let (res, conn) = {
        let mut d = lock(shared);
        let udp = d.udp_out.clone().map(|out| UdpPath::new(secret.bytes(), false, None, out));
        let udp_id = udp.as_ref().map(|u| u.id);
        let peer = Peer::new(lanes, cancel_tx, udp);
        let conn = peer.conn;
        let res = contain(|| match hello {
            Hello::Join { auth, member, sig } => {
                d.admit(room_id, &auth, member, &sig, &handshake_hash, peer)
            }
            Hello::Resume { member, next_seq, sig } => {
                d.resume_member(room_id, (member, next_seq, &sig), &handshake_hash, peer)
            }
        })
        .unwrap_or_else(|()| {
            d.contained_fault(&room_id);
            Err("internal error".into())
        });
        if let (Ok(()), Some(id)) = (&res, udp_id) {
            d.udp_index.insert(id, (room_id, PeerKind::Member(member)));
        }
        (res, conn)
    };
    if let Err(reason) = &res {
        let _ = tx.try_send(Arc::new(deny(reason)));
    }
    drop((tx, pass));
    tokio::spawn(writer_task(rxs, writer));
    res.ok().map(|()| Admitted { reader, cancel, room_id, member, conn })
}

/// The far end's proof that it is this host, on this very channel.
fn host_proven(host_pk: &[u8; 32], handshake_hash: &[u8], sig: &[u8]) -> bool {
    verify(host_pk, &channel_binding(handshake_hash, "host"), sig)
}

/// Where the host's UDP socket is: its TCP address. Resolved only when the UDP
/// fast path is actually on: in Tor mode the system resolver must never see
/// the address (a cleartext DNS query for a room's onion would link its
/// members' IPs to the room).
async fn host_udp_addr(shared: &Shared, addr: &str) -> Option<std::net::SocketAddr> {
    let udp_enabled = {
        let d = lock(shared);
        d.udp_out.is_some() && !d.net.is_tor()
    };
    if !should_resolve_for_udp(addr, udp_enabled) {
        return None;
    }
    tokio::net::lookup_host(addr).await.ok()?.next()
}

/// Member side: dial a host from an invite code and join its room. `notify`
/// gets a line for the user if this takes someone else's decision.
pub async fn join(
    shared: Shared,
    transport: Arc<Transport>,
    code: &str,
    password: Option<&str>,
    notify: impl Fn(&str),
) -> Result<RoomId> {
    let invite = Invite::decode(code)?;
    let room_id = invite.room_id;
    let (me, nukes) = {
        let d = lock(&shared);
        if d.rooms.contains_key(&room_id) {
            bail!("already in that room");
        }
        (d.active_identity()?, d.nukes)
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
            Some(tokio::task::spawn_blocking(move || password_key(&pw, &room_id, &token)).await??)
        }
    };

    let conn = transport.dial(&invite.addr, invite.onion_key.as_ref()).await?;
    let (mut reader, mut writer) = (conn.reader, conn.writer);
    let hash = conn.handshake_hash;
    let member = MemberInfo { name: me.name.clone(), id: me.public() };
    let sig = me.sign(&channel_binding(&hash, "member"));
    let (caps, token) = (Caps::OURS, invite.token);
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
        notify("waiting for the host to let you in");
        reply = tokio::time::timeout(APPROVAL_TIMEOUT + JOIN_TIMEOUT, reader.recv())
            .await
            .context("the host didn't answer the request")??;
    }
    let (mut cfg, host, host_sig, epoch, sealed_key, members, next_seq, head) = match reply {
        WireMsg::JoinOk {
            cfg, host, host_sig, epoch, sealed_key, members, next_seq, head, ..
        } => (cfg, host, host_sig, epoch, sealed_key, members, next_seq, head),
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
        &open_sealed(&me, &sealed_key, &room_key_ctx(&room_id, epoch))
            .map_err(|_| anyhow!("can't open room key"))?,
    )?;
    let host_udp = host_udp_addr(&shared, &invite.addr).await;

    // Settings are signed as the host sent them...
    let chain = Chain::resume(room_id, host.id.sign_pk, &cfg, next_seq, head);
    // ...and scrubbed for display, like everything else it told us.
    let scrub = |m: MemberInfo| MemberInfo { name: clean(&m.name), id: m.id };
    cfg.name = clean(&cfg.name);
    let resume = cfg.resume;

    let (lanes, rxs) = lanes();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let conn_id;
    {
        let mut d = lock(&shared);
        // Joining took a while: look again.
        if d.nukes != nukes {
            bail!("cancelled: you nuked everything");
        }
        if d.rooms.contains_key(&room_id) {
            bail!("already in that room");
        }
        let ev = d.events.clone();
        let out = d.udp_out.clone();
        let udp = out.map(|out| UdpPath::new(conn.secret.bytes(), true, host_udp, out));
        if let Some(u) = &udp {
            d.udp_index.insert(u.id, (room_id, PeerKind::Host));
        }
        let peer = Peer::new(lanes, cancel_tx, udp);
        conn_id = peer.conn;
        let base = RoomBase {
            cfg,
            me,
            host: scrub(host),
            members: members.into_iter().map(scrub).collect(),
            key,
            epoch,
            chain,
            role: Role::Member { host: peer },
            addr: String::new(),
        };
        let mut room = Room::new(&d, base);
        if resume {
            let key = invite.onion_key.map(|k| Locked::from_bytes(&k));
            room.dial = Some((invite.addr.clone(), key));
        }
        let (host, fp) = (room.host.name.clone(), room.host.id.fingerprint());
        let line = room.describe(&format!("joined · host {host} [{fp}]"));
        room.system(&ev, line);
        d.emit(IpcEvent::Room { room: room.summary() });
        d.rooms.insert(room_id, room);
        d.refresh_power();
    }
    tokio::spawn(writer_task(rxs, writer));
    tokio::spawn(reader_loop(shared, reader, cancel_rx, room_id, PeerKind::Host, conn_id));
    Ok(room_id)
}

/// Member: keep trying to get back to the host until it works or the room is
/// gone. The ticker ends the room when the grace window is over.
pub async fn reconnect(shared: Shared, transport: Arc<Transport>, room_id: RoomId) {
    let mut pause = Duration::from_millis(500);
    while let Ok(false) = try_resume(&shared, &transport, room_id).await.or(Ok::<_, ()>(false)) {
        let waiting = lock(&shared).rooms.get(&room_id).is_some_and(|r| r.lost.is_some());
        if !waiting {
            return;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(5));
    }
}

/// One attempt. `Ok(true)` when there's nothing left to do.
async fn try_resume(shared: &Shared, transport: &Transport, room_id: RoomId) -> Result<bool> {
    let (addr, onion_key, me, host_pk, next_seq) = {
        let d = lock(shared);
        let Some(room) = d.rooms.get(&room_id).filter(|r| r.lost.is_some()) else {
            return Ok(true);
        };
        let (addr, key) = room.dial.as_ref().context("no address")?;
        let key = key.as_ref().map(|k| Locked::<32>::from_bytes(k.bytes()));
        (addr.clone(), key, room.me.clone(), room.chain.host_pk, room.chain.next_seq)
    };
    let conn = transport.dial(&addr, onion_key.as_ref().map(|k| k.bytes())).await?;
    let (mut reader, mut writer) = (conn.reader, conn.writer);
    let sig = me.sign(&resume_bytes(&conn.handshake_hash, &room_id, next_seq));
    let member = me.public().sign_pk;
    writer.send(&WireMsg::Resume { room_id, member, next_seq, sig }).await?;
    match recv(&mut reader).await {
        Some(WireMsg::ResumeOk { host_sig })
            if host_proven(&host_pk, &conn.handshake_hash, &host_sig) => {}
        // Whoever said no hasn't proven to be the host: keep trying.
        _ => bail!("not let back in"),
    }
    let host_udp = host_udp_addr(shared, &addr).await;
    let (lanes, rxs) = lanes();
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let conn_id;
    {
        let mut d = lock(shared);
        let ev = d.events.clone();
        let out = d.udp_out.clone();
        let Some(room) = d.rooms.get_mut(&room_id).filter(|r| r.lost.is_some()) else {
            return Ok(true);
        };
        let udp = out.map(|out| UdpPath::new(conn.secret.bytes(), true, host_udp, out));
        let udp_id = udp.as_ref().map(|u| u.id);
        let peer = Peer::new(lanes, cancel_tx, udp);
        conn_id = peer.conn;
        room.role = Role::Member { host: peer };
        room.lost = None;
        room.system(&ev, "back in the room");
        ev.send(IpcEvent::Room { room: room.summary() });
        if let Some(id) = udp_id {
            d.udp_index.insert(id, (room_id, PeerKind::Host));
        }
    }
    tokio::spawn(writer_task(rxs, writer));
    let kind = PeerKind::Host;
    tokio::spawn(reader_loop(shared.clone(), reader, cancel_rx, room_id, kind, conn_id));
    Ok(true)
}

/// Longest the sender itself waits on a receiver that takes nothing.
const SEND_WAIT: Duration = Duration::from_secs(60);

/// Where the bytes of an outgoing file come from.
struct Source {
    size: u64,
    hash: [u8; 32],
    data: Box<dyn AsyncRead + Send + Unpin>,
    /// Something to tell the sender about the file's hidden contents.
    note: Option<String>,
}

/// Open a file to send. Photos lose their metadata (place, camera, time).
fn open_source(mut file: std::fs::File, name: &str) -> Result<Source> {
    use std::io::{Read, Seek};
    let len = file.metadata()?.len();
    if len > MAX_FILE_SIZE {
        bail!("file too large (max {})", human_size(MAX_FILE_SIZE));
    }
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e).to_ascii_lowercase();
    let photo = ["jpg", "jpeg", "jpe", "jfif", "png", "webp"].contains(&ext.as_str());
    let warn = || {
        Some(format!(
            "⚠ '{name}' may say where and when it was made; commx can't remove that from this file"
        ))
    };
    if photo && len <= photo::MAX_PHOTO {
        let mut raw = Zeroizing::new(Vec::with_capacity(len as usize + 1));
        (&file).take(photo::MAX_PHOTO).read_to_end(&mut raw)?;
        file.rewind()?;
        if let Some(clean) = photo::strip(&raw) {
            let note = (clean.len() < raw.len())
                .then(|| format!("removed hidden photo data (place, camera, time) from '{name}'"));
            return Ok(Source {
                size: clean.len() as u64,
                hash: *blake3::hash(&clean).as_bytes(),
                data: Box::new(std::io::Cursor::new(Wiped(clean))),
                note,
            });
        }
    }
    let (size, hash) = hash_file(&mut file)?;
    file.rewind().context("this file can't be read twice")?;
    let f = tokio::fs::File::from_std(file);
    let note = if photo || photo::may_keep_metadata(name) { warn() } else { None };
    Ok(Source { size, hash, data: Box::new(f), note })
}

/// `Zeroizing<Vec<u8>>` as something a `Cursor` can read.
struct Wiped(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Wiped {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Share a file: hash it, announce it through the chain, then stream
/// encrypted chunks on the bulk lane.
///
/// `raw_name` (debug builds only, for tests) announces the file under an
/// unsanitized name, impersonating a malicious sender.
pub async fn send_file(
    shared: Shared,
    room_id: RoomId,
    file: std::fs::File,
    name: &str,
    raw_name: Option<String>,
) -> Result<()> {
    let mut name = safe_file_name(name);
    let n = name.clone();
    let src = tokio::task::spawn_blocking(move || open_source(file, &n)).await??;
    let Source { size, hash, mut data, note } = src;
    if let (true, Some(raw)) = (cfg!(debug_assertions), raw_name) {
        name = raw;
    }
    let key = Locked::<32>::random();
    let meta =
        FileMeta { name, size, chunks: FileMeta::expected_chunks(size), hash, key: *key.bytes() };
    let mut file_id = [0u8; 16];
    OsRng.fill_bytes(&mut file_id);

    let (mut targets, sig) = {
        let mut d = lock(&shared);
        let ev = d.events.clone();
        let room = d.rooms.get_mut(&room_id).ok_or_else(|| anyhow!("no such room"))?;
        if let Some(n) = note {
            room.system(&ev, n);
        }
        room.announce_file(&ev, file_id, &meta)?
    };
    // Until the announcement comes back in a block, nobody knows this file
    // and its chunks would be thrown away.
    if let Some(sig) = &sig {
        loop {
            {
                let d = lock(&shared);
                let room = d.rooms.get(&room_id).ok_or_else(|| anyhow!("the room is gone"))?;
                if room.files.contains_key(&file_id) {
                    break;
                }
                if !room.pending.waiting(sig) {
                    bail!("the host didn't take the file");
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let mut buf = Zeroizing::new(vec![0u8; FILE_CHUNK]);
    let mut sent = 0u64;
    for idx in 0..meta.chunks {
        {
            let mut d = lock(&shared);
            let room = d.rooms.get_mut(&room_id).ok_or_else(|| anyhow!("the room is gone"))?;
            let f = room.files.get_mut(&file_id).ok_or_else(|| anyhow!("the file is gone"))?;
            if matches!(f.state, FileState::Failed(_)) {
                return Ok(()); // cancelled
            }
            f.state = FileState::Sending(idx);
        }
        let mut n = 0;
        while n < FILE_CHUNK {
            let r = data.read(&mut buf[n..]).await?;
            if r == 0 {
                break;
            }
            n += r;
        }
        sent += n as u64;
        let (nonce, ct) = aead_encrypt(key.bytes(), &buf[..n], &chunk_aad(&file_id, idx))?;
        let msg = Arc::new(WireMsg::FileChunk { room_id, file_id, idx, nonce, ct });
        let slow = relay(targets.clone(), msg, SEND_WAIT).await;
        targets.retain(|(pk, tx)| !slow.contains(pk) && !tx.is_closed());
        let mut d = lock(&shared);
        let ev = d.events.clone();
        let Some(room) = d.rooms.get_mut(&room_id) else { bail!("the room is gone") };
        if room.is_host() {
            slow.into_iter().for_each(|pk| room.skip_file(&ev, file_id, pk));
        } else if targets.is_empty() {
            if let Some(f) = room.files.get_mut(&file_id) {
                f.fail("connection lost");
                let line = format!("📎 #{} failed: connection lost", f.no);
                room.system(&ev, line);
            }
            return Ok(());
        }
    }

    let mut d = lock(&shared);
    let ev = d.events.clone();
    if let Some(room) = d.rooms.get_mut(&room_id) {
        let Some(e) = room.files.get_mut(&file_id) else { return Ok(()) };
        let line = if sent != size {
            e.fail("file changed while sending");
            format!("📎 #{} failed: file changed while sending", e.no)
        } else {
            e.state = FileState::Sent;
            format!("📎 #{} sent", e.no)
        };
        room.system(&ev, line);
    }
    Ok(())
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
