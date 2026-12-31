//! Tunnels between real nodes in one process, with hosts and members that
//! don't play by the rules.

mod dgram;
mod direct;

use super::end::{prologue, Hello, LABELS};
use super::mux::{Frame, MAX_STREAMS};
use super::*;
use crate::app::{pump, Event};
use crate::link::{lanes, LaneRx, Peer};
use crate::noise::Handshake;
use crate::transport::{Spot, Transport};
use commx_core::identity::Identity;
use commx_core::invite::Invite;
use commx_core::room::{KillMode, RoomConfig};
use commx_core::wire::channel_binding;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Sees every record a host carries: (from, to, message). What it returns is
/// carried instead.
pub(crate) type Meddler =
    Box<dyn FnMut(&mut Network, [u8; 32], WireMsg) -> Vec<([u8; 32], [u8; 32], WireMsg)> + Send>;

struct Prog {
    node: Node,
    seen: Vec<String>,
}

impl App for Prog {
    type Work = ();

    fn node(&mut self) -> &mut Node {
        &mut self.node
    }

    fn on_event(&mut self, _: RoomId, event: Event) {
        self.seen.push(match event {
            Event::Ended { reason, .. } => format!("ended: {reason}"),
            Event::ListsDiffer { name, .. } => format!("lists differ: {name}"),
            Event::Left { name, .. } => format!("-{name}"),
            Event::Reconnected => "reconnected".into(),
            _ => return,
        });
    }

    fn on_message(&mut self, _: RoomId, _: PeerKind, _: WireMsg) -> Option<()> {
        None
    }

    async fn work(_: &Shared<Self>, _: RoomId, _: PeerKind, (): ()) {}
}

type Program = Shared<Prog>;

async fn node(tunnels: bool) -> Program {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    let mut node = Node::new(Arc::new(Transport::tcp(addr)));
    if tunnels {
        node.allow_tunnels();
    }
    let shared = Arc::new(Mutex::new(Prog { node, seen: Vec::new() }));
    crate::node::start(&shared, Some(tcp), None);
    shared
}

fn found(at: &Program, resume: bool) -> RoomId {
    let mut p = lock(at);
    let addr = p.node.transport().advertised();
    let mut cfg = RoomConfig::new("net", KillMode::HostOnly, 10);
    cfg.resume = resume;
    p.node.create(Arc::new(Identity::generate("alice")), cfg, false, addr).unwrap()
}

async fn enter(at: &Program, id: &RoomId, name: &str, tunnels: bool) -> Program {
    let code = lock(at).node.make_invite(id, None, None).unwrap();
    let new = node(tunnels).await;
    let me = Arc::new(Identity::generate(name));
    crate::join::join(&new, me, Invite::decode(&code).unwrap(), None, || ()).await.unwrap();
    new
}

/// alice hosts; bob and carol are in.
async fn three() -> (Program, Program, Program, RoomId) {
    let a = node(true).await;
    let id = found(&a, false);
    let b = enter(&a, &id, "bob", true).await;
    let c = enter(&a, &id, "carol", true).await;
    knows(&b, &id, "carol").await;
    (a, b, c, id)
}

async fn knows(p: &Program, id: &RoomId, name: &str) {
    until(|| lock(p).node.network(id).unwrap().members().iter().any(|m| m.name == name)).await
}

async fn until(f: impl Fn() -> bool) {
    for _ in 0..1000 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened");
}

fn me(p: &Program, id: &RoomId) -> [u8; 32] {
    lock(p).node.network(id).unwrap().my_pk()
}

fn listen(p: &Program, id: &RoomId, port: u16) -> Listener {
    lock(p).node.listen(id, port, "", Allow::Everyone).unwrap()
}

/// Sends back whatever it gets, on every stream.
fn echo(mut l: Listener) {
    tokio::spawn(async move {
        while let Some(s) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(s);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
}

fn noise(n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    OsRng.fill_bytes(&mut v);
    v
}

/// Send, half-close, and read everything back.
async fn there_and_back(s: Stream, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let (mut r, mut w) = tokio::io::split(s);
    let send = async {
        w.write_all(data).await?;
        w.shutdown().await
    };
    let mut back = Vec::new();
    let (sent, got) = tokio::join!(send, r.read_to_end(&mut back));
    sent?;
    got?;
    Ok(back)
}

#[tokio::test]
async fn streams_work_between_everyone() {
    let (a, b, c, id) = three().await;
    let mut l = listen(&c, &id, 8080);
    let (bob, carol) = (me(&b, &id), me(&c, &id));
    let (s, t) = tokio::join!(connect(&b, &id, &carol, 8080), l.accept());
    let (s, t) = (s.unwrap(), t.unwrap());
    assert_eq!((s.peer(), t.peer()), (carol, bob));
    drop((s, t));
    echo(l);

    let data = noise(3_000_000);
    let s = connect(&b, &id, &carol, 8080).await.unwrap();
    assert!(there_and_back(s, &data).await.unwrap() == data);
    // The host is a member like any other, both ways.
    let s = connect(&a, &id, &carol, 8080).await.unwrap();
    assert!(there_and_back(s, &data).await.unwrap() == data);
    echo(listen(&a, &id, 1));
    let s = connect(&b, &id, &me(&a, &id), 1).await.unwrap();
    assert!(there_and_back(s, &data).await.unwrap() == data);

    // Talking to each other showed the lists to be the same.
    let net = |p: &Program, who: &[u8; 32]| lock(p).node.network(&id).unwrap().confirmed_by(who);
    assert_eq!(net(&c, &me(&a, &id)), ["bob"]);
    assert_eq!(net(&b, &bob), ["carol"]);
    assert!(net(&b, &carol).is_empty(), "neither they themselves nor the host count");
    let d = enter(&a, &id, "dave", true).await;
    knows(&b, &id, "dave").await;
    assert!(net(&b, &me(&d, &id)).is_empty(), "compared before dave was here");
}

#[tokio::test]
async fn a_closed_port_and_a_forbidden_one_look_the_same() {
    let (a, b, c, id) = three().await;
    let carol = me(&c, &id);
    let only = Allow::Only(HashSet::from([me(&a, &id)]));
    let mut l = lock(&c).node.listen(&id, 22, "", only).unwrap();
    assert!(lock(&c).node.listen(&id, 22, "", Allow::Everyone).is_none(), "taken");
    for port in [22, 23] {
        assert_eq!(connect(&b, &id, &carol, port).await.err(), Some(Gone::Refused));
    }
    let (s, t) = tokio::join!(connect(&a, &id, &carol, 22), l.accept());
    assert!(s.is_ok() && t.is_some());
    drop(l);
    assert_eq!(connect(&a, &id, &carol, 22).await.err(), Some(Gone::Refused));
}

#[tokio::test]
async fn a_program_that_never_answers_is_not_waited_for() {
    let (_a, b, c, id) = three().await;
    let carol = me(&c, &id);
    let mut l = listen(&c, &id, 5);
    assert_eq!(connect(&b, &id, &carol, 5).await.err(), Some(Gone::TimedOut));
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The one that gave up is skipped.
    let (s, t) = tokio::join!(connect(&b, &id, &carol, 5), l.accept());
    let (mut s, mut t) = (s.unwrap(), t.unwrap());
    s.write_all(b"x").await.unwrap();
    assert_eq!(t.read_u8().await.unwrap(), b'x');
}

#[tokio::test]
async fn one_slow_reader_holds_up_nobody_else() {
    let (_a, b, c, id) = three().await;
    let carol = me(&c, &id);
    let mut l = listen(&c, &id, 5);
    let (slow, _unread) = tokio::join!(connect(&b, &id, &carol, 5), l.accept());
    let mut slow = slow.unwrap();
    // It takes what fits, and then no more.
    let filling = tokio::spawn(async move {
        let _ = slow.write_all(&noise(5_000_000)).await;
        slow
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!filling.is_finished());
    echo(l);
    let data = noise(500_000);
    let s = connect(&b, &id, &carol, 5).await.unwrap();
    assert!(there_and_back(s, &data).await.unwrap() == data);
    // The network itself is fine, too.
    assert!(lock(&b).node.network(&id).is_some());
}

#[tokio::test]
async fn many_streams_at_once_stay_apart() {
    let (_a, b, c, id) = three().await;
    let carol = me(&c, &id);
    echo(listen(&c, &id, 5));
    let mut all = tokio::task::JoinSet::new();
    for i in 0..60 {
        let b = b.clone();
        all.spawn(async move {
            let data = noise(1000 * i);
            let s = connect(&b, &id, &carol, 5).await.unwrap();
            assert!(there_and_back(s, &data).await.unwrap() == data);
        });
    }
    while let Some(r) = all.join_next().await {
        r.unwrap();
    }
    assert_eq!(lock(&b).node.network(&id).unwrap().tunnels.ends.len(), 1, "one tunnel does");
}

#[tokio::test]
async fn everything_stops_with_the_network_or_the_membership() {
    let (a, b, c, id) = three().await;
    let (bob, carol) = (me(&b, &id), me(&c, &id));
    let mut l = listen(&c, &id, 5);
    let (s, t) = tokio::join!(connect(&b, &id, &carol, 5), l.accept());
    let (mut s, mut t) = (s.unwrap(), t.unwrap());
    s.write_all(b"hi").await.unwrap();
    let mut two = [0; 2];
    t.read_exact(&mut two).await.unwrap();

    // Bob leaves: carol's end fails, it doesn't just look finished.
    {
        let mut p = lock(&b);
        p.node.end(&id, "bye", true);
        pump(&mut *p);
    }
    let e = s.read(&mut two).await.unwrap_err();
    assert!(e.to_string().contains("the network ended: bye"), "{e}");
    assert!(t.read(&mut two).await.is_err());
    until(|| lock(&c).seen.contains(&"-bob".to_string())).await;
    assert_eq!(connect(&c, &id, &bob, 5).await.err(), Some(Gone::Unreachable));
    let tunnels = |p: &Program| {
        let p = lock(p);
        let t = &p.node.network(&id).unwrap().tunnels;
        t.ends.len() + t.carried.len()
    };
    until(|| tunnels(&a) + tunnels(&c) == 0).await;

    // The host ends it: listeners hear about it.
    let (s, t) = tokio::join!(connect(&a, &id, &carol, 5), l.accept());
    let (_s, mut t) = (s.unwrap(), t.unwrap());
    {
        let mut p = lock(&a);
        p.node.end(&id, "done", true);
        pump(&mut *p);
    }
    let e = t.read(&mut two).await.unwrap_err();
    assert!(e.to_string().contains("host nuked the room"), "{e}");
    assert!(l.accept().await.is_none());
    assert!(matches!(connect(&c, &id, &bob, 5).await, Err(Gone::Network(_))));
}

/// Nobody says goodbye when a network goes away.
#[tokio::test]
async fn a_link_gone_silent_is_replaced_in_time() {
    for resume in [true, false] {
        let (a, b) = (node(false).await, node(false).await);
        let id = found(&a, resume);
        dgram::join(&a, &id, "bob", &b).await;
        let silent = |p: &Program, secs| {
            let ago = std::time::Instant::now() - Duration::from_secs(secs);
            let mut p = lock(p);
            match &mut p.node.network_mut(&id).unwrap().role {
                Role::Host { peers } => peers.values_mut().for_each(|p| p.last_seen = ago),
                Role::Member { host } => host.last_seen = ago,
            }
            p.node.tick();
            let net = p.node.network(&id).unwrap();
            (net.lost.is_some(), net.away.len())
        };
        // Two missed heartbeats, and a little: 7 of the 10 seconds.
        assert_eq!(silent(&b, 6), (false, 0));
        assert_eq!(silent(&a, 8), (false, resume as usize));
        assert_eq!(silent(&b, 8), (resume, 0));
        if resume {
            let back = || {
                let (a, b) = (lock(&a), lock(&b));
                let (a, b) = (a.node.network(&id).unwrap(), b.node.network(&id).unwrap());
                a.away.is_empty() && b.lost.is_none()
            };
            for _ in 0..100 {
                if back() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(back());
        }
    }
}

#[tokio::test]
async fn a_broken_link_breaks_its_tunnels_and_new_ones_work_after_it_is_back() {
    let a = node(true).await;
    let id = found(&a, true);
    let b = enter(&a, &id, "bob", true).await;
    let alice = me(&a, &id);
    echo(listen(&a, &id, 5));
    let mut s = connect(&b, &id, &alice, 5).await.unwrap();
    {
        let mut p = lock(&b);
        let Role::Member { host } = &p.node.network(&id).unwrap().role else { panic!() };
        let conn = host.conn;
        p.node.connection_lost(id, PeerKind::Host, conn);
        pump(&mut *p);
    }
    assert!(s.read(&mut [0; 1]).await.is_err());
    assert_eq!(connect(&b, &id, &alice, 5).await.err(), Some(Gone::Unreachable));
    until(|| lock(&b).seen.contains(&"reconnected".to_string())).await;
    let s = connect(&b, &id, &alice, 5).await.unwrap();
    assert_eq!(there_and_back(s, b"again").await.unwrap(), b"again");
}

#[tokio::test]
async fn nodes_that_do_not_know_tunnels_never_see_one() {
    let a = node(true).await;
    let id = found(&a, false);
    let b = enter(&a, &id, "bob", true).await;
    let old = enter(&a, &id, "old", false).await;
    knows(&b, &id, "old").await;
    let pk = me(&old, &id);
    assert_eq!(connect(&b, &id, &pk, 5).await.err(), Some(Gone::Unreachable));
    assert_eq!(connect(&a, &id, &pk, 5).await.err(), Some(Gone::Off));
    assert_eq!(connect(&old, &id, &me(&b, &id), 5).await.err(), Some(Gone::Off));
    // A message it can't decode would have cost it the connection.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(lock(&a).node.network(&id).unwrap().members().iter().any(|m| m.name == "old"));

    // And a host that doesn't: nobody bothers it.
    let a = node(false).await;
    let id = found(&a, false);
    let b = enter(&a, &id, "bob", true).await;
    assert_eq!(connect(&b, &id, &me(&a, &id), 5).await.err(), Some(Gone::Off));
}

// A hostile host.

/// Runs one download through a host that meddles from the `from`th data
/// record on, and checks that what arrives is the truth or an error.
async fn download_despite(
    name: &str,
    mut meddle: impl FnMut(usize, WireMsg) -> Vec<WireMsg> + Send + 'static,
) {
    let (a, b, c, id) = three().await;
    let (bob, carol) = (me(&b, &id), me(&c, &id));
    let mut l = listen(&c, &id, 5);
    let (s, t) = tokio::join!(connect(&b, &id, &carol, 5), l.accept());
    let (mut s, mut t) = (s.unwrap(), t.unwrap());
    let mut n = 0;
    lock(&a).node.network_mut(&id).unwrap().tunnels.meddle = Some(Box::new(move |_, who, m| {
        let to = if who == bob { carol } else { bob };
        if who != carol || !matches!(m, WireMsg::TunnelData { .. }) {
            return vec![(who, to, m)];
        }
        n += 1;
        meddle(n, m).into_iter().map(|m| (who, to, m)).collect()
    }));
    let data = noise(2_000_000);
    let sent = data.clone();
    tokio::spawn(async move {
        let _ = t.write_all(&sent).await;
        let _ = t.shutdown().await;
    });
    let mut got = Vec::new();
    let mut buf = vec![0; 10_000];
    let started = Instant::now();
    let end = loop {
        match s.read(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => break Err(e),
        }
    };
    assert!(data.starts_with(&got), "{name}: wrong bytes");
    let e = end.expect_err(&format!("{name}: looked fine after {} bytes", got.len()));
    assert!(got.len() < data.len(), "{name}");
    // Silence takes DEAF to notice, and a busy machine some more.
    assert!(started.elapsed() < Duration::from_secs(30), "{name}: {e} took too long");
    // Only the tunnel broke.
    assert!(lock(&b).node.network(&id).is_some() && lock(&c).node.network(&id).is_some());
}

#[tokio::test]
async fn a_host_that_meddles_gets_a_closed_tunnel() {
    fn data(m: &mut WireMsg) -> &mut Vec<u8> {
        match m {
            WireMsg::TunnelData { data, .. } => data,
            _ => panic!(),
        }
    }
    let mut held = None;
    let mut first = None;
    tokio::join!(
        download_despite("drops one", |n, m| if n == 10 { vec![] } else { vec![m] }),
        download_despite("repeats one", |n, m| {
            if n == 10 {
                vec![m.clone(), m]
            } else {
                vec![m]
            }
        }),
        download_despite("swaps two", move |n, m| match n {
            10 => {
                held = Some(m);
                vec![]
            }
            11 => vec![m, held.take().unwrap()],
            _ => vec![m],
        }),
        download_despite("replays an old one", move |n, m| match n {
            1 => {
                first = Some(m.clone());
                vec![m]
            }
            80 => vec![first.take().unwrap()],
            _ => vec![m],
        }),
        download_despite("flips a bit", |n, mut m| {
            if n == 10 {
                let d = data(&mut m);
                let at = d.len() / 2;
                d[at] ^= 1;
            }
            vec![m]
        }),
        download_despite("cuts one short", |n, mut m| {
            if n == 10 {
                data(&mut m).pop();
            }
            vec![m]
        }),
        download_despite("makes one up", |n, mut m| {
            if n == 10 {
                *data(&mut m) = noise(500);
            }
            vec![m]
        }),
        download_despite("goes quiet", |n, m| if n >= 10 { vec![] } else { vec![m] }),
        download_despite("says it's finished", |n, m| match (n, m) {
            (10, WireMsg::TunnelData { room_id, tunnel, peer, .. }) => {
                vec![WireMsg::TunnelClose { room_id, tunnel, peer, reason: 0 }]
            }
            (_, m) => vec![m],
        }),
    );
}

/// The host answers in carol's place, or opens a tunnel in bob's name.
#[tokio::test]
async fn a_host_in_the_middle_can_not_pose_as_a_member() {
    let (a, b, c, id) = three().await;
    let (bob, carol) = (me(&b, &id), me(&c, &id));
    echo(listen(&c, &id, 5));
    let mut hs: Option<Handshake> = None;
    let reached = Arc::new(AtomicU32::new(0));
    let proofs = reached.clone();
    lock(&a).node.network_mut(&id).unwrap().tunnels.meddle = Some(Box::new(move |net, who, m| {
        if who != bob {
            return vec![];
        }
        let reply = |net: &Network, tunnel, data: Vec<u8>| {
            let msg = WireMsg::TunnelData { room_id: net.id(), tunnel, peer: carol, data };
            net.lane_to(&bob).unwrap().push((carol, tunnel), msg, 256, Payer::Nobody);
        };
        match m {
            WireMsg::TunnelOpen { tunnel, data, .. } => {
                net.lane_to(&bob).unwrap().open(net.id(), (carol, tunnel));
                let mut h = Handshake::new(false, &prologue(&net.id(), &bob, &carol)).unwrap();
                h.read(&data).unwrap();
                reply(net, tunnel, h.write().unwrap());
                hs = Some(h);
            }
            WireMsg::TunnelData { tunnel, data, .. } => {
                // Bob can't know yet: the handshake itself proves nothing.
                let Some(mut h) = hs.take() else { return vec![] };
                h.read(&data).unwrap();
                let mut session = h.finish(&LABELS).unwrap();
                let sig = net.me().sign(&channel_binding(&session.hash, "cxn-target"));
                let hello = Hello { sig, greeting: net.greeting(), features: 0 };
                let plain = postcard::to_allocvec(&hello).unwrap();
                reply(net, tunnel, session.sealer.seal(&plain).unwrap());
                proofs.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        vec![]
    }));
    assert_eq!(connect(&b, &id, &carol, 5).await.err(), Some(Gone::Broken));
    assert_eq!(reached.load(Ordering::Relaxed), 1, "it did get as far as the proof");

    // Bob asks for a tunnel, and the host says it's from alice (itself).
    let alice = me(&a, &id);
    lock(&a).node.network_mut(&id).unwrap().tunnels.meddle =
        Some(Box::new(
            move |_, who, m| {
                if who == bob {
                    vec![(alice, carol, m)]
                } else {
                    vec![(who, bob, m)]
                }
            },
        ));
    let res = tokio::time::timeout(Duration::from_secs(2), connect(&b, &id, &carol, 5)).await;
    assert!(!matches!(res, Ok(Ok(_))), "carol must not take bob for alice");
}

#[tokio::test]
async fn a_host_that_told_us_different_members_is_found_out() {
    let (_a, b, c, id) = three().await;
    let carol = me(&c, &id);
    echo(listen(&c, &id, 5));
    // What bob would hold if the host had given him another key for carol's
    // files and messages than carol's own.
    {
        let mut p = lock(&b);
        let net = p.node.network_mut(&id).unwrap();
        net.members.iter_mut().find(|m| m.name == "carol").unwrap().id.dh_pk = [9; 32];
        net.note_members(None);
    }
    assert_eq!(connect(&b, &id, &carol, 5).await.err(), Some(Gone::ListsDiffer));
    until(|| lock(&b).seen.contains(&"lists differ: carol".to_string())).await;
    until(|| lock(&c).seen.contains(&"lists differ: bob".to_string())).await;
    // A false alarm mustn't end the network, or any member could.
    assert!(lock(&b).node.network(&id).is_some() && lock(&c).node.network(&id).is_some());
    assert!(lock(&b).node.network(&id).unwrap().tunnels.confirmed.is_empty());
}

#[tokio::test]
async fn greetings_are_compared_at_the_same_point() {
    let (_a, b, c, id) = three().await;
    let ours = lock(&b).node.network(&id).unwrap().greeting();
    let p = lock(&c);
    let net = p.node.network(&id).unwrap();
    assert_eq!(net.compare(&ours), Compared::Same);
    let with = |f: fn(&mut Greeting)| {
        let mut g = ours.clone();
        f(&mut g);
        net.compare(&g)
    };
    assert_eq!(with(|g| g.next_seq += 1), Compared::Behind);
    assert_eq!(with(|g| g.next_seq -= 1), Compared::CantTell, "carol wasn't there");
    assert_eq!(with(|g| g.head[0] ^= 1), Compared::Different);
    assert_eq!(with(|g| g.members[0] ^= 1), Compared::Different);
}

// A hostile member, seen by the host that carries for it.

/// A host with members whose links nobody empties.
fn stuck_host(names: &[&str]) -> (Node, RoomId, Vec<[u8; 32]>, Vec<LaneRx>) {
    let mut node = Node::new(Arc::new(Transport::tcp("127.0.0.1:1".into())));
    node.allow_tunnels();
    let me = Arc::new(Identity::generate("alice"));
    let cfg = RoomConfig::new("net", KillMode::HostOnly, 10);
    let id = node.create(me, cfg, false, "127.0.0.1:1".into()).unwrap();
    let net = node.network_mut(&id).unwrap();
    let (mut pks, mut rxs) = (Vec::new(), Vec::new());
    for name in names {
        let who = Identity::generate(*name).public();
        net.members.push(MemberInfo { name: name.to_string(), id: who });
        net.tunnels.features.insert(who.sign_pk, TUNNELS);
        let (l, rx) = lanes();
        let peer = Peer::new(l, tokio::sync::oneshot::channel().0, None);
        let Role::Host { peers } = &mut net.role else { panic!() };
        peers.insert(who.sign_pk, peer);
        pks.push(who.sign_pk);
        rxs.push(rx);
    }
    (node, id, pks, rxs)
}

async fn next(rx: &LaneRx) -> Option<WireMsg> {
    let m = tokio::time::timeout(Duration::from_millis(20), rx.3.next()).await.ok()?;
    Some((*m).clone())
}

#[tokio::test]
async fn the_host_lends_every_tunnel_only_so_much() {
    let (mut node, id, pks, rx) = stuck_host(&["bob", "carol"]);
    let net = node.network_mut(&id).unwrap();
    let (bob, carol) = (pks[0], pks[1]);
    let tunnel = [7; 16];
    let from = PeerKind::Member(bob);
    let open = |peer| WireMsg::TunnelOpen { room_id: id, tunnel, peer, data: vec![0; 1000] };
    let data = |n| WireMsg::TunnelData { room_id: id, tunnel, peer: carol, data: vec![0; n] };
    assert!(net.on_tunnel(from, open(carol)).is_none());
    // The sender is who sent it.
    let Some(WireMsg::TunnelOpen { peer, .. }) = next(&rx[1]).await else { panic!() };
    assert_eq!(peer, bob);
    for _ in 0..16 {
        net.on_tunnel(from, data(16_000));
    }
    assert_eq!(net.tunnels.carried.len(), 1);
    assert!(next(&rx[0]).await.is_none(), "no credit before anything moved");
    net.on_tunnel(from, data(16_000));
    assert_eq!(net.tunnels.carried.len(), 0, "more than it was lent");
    assert!(matches!(next(&rx[0]).await, Some(WireMsg::TunnelClose { reason: 4, .. })));
    // Tiny records cost something, too.
    net.on_tunnel(
        from,
        WireMsg::TunnelOpen { room_id: id, tunnel: [8; 16], peer: carol, data: vec![] },
    );
    let tiny = || WireMsg::TunnelData { room_id: id, tunnel: [8; 16], peer: carol, data: vec![0] };
    for _ in 0..1023 {
        net.on_tunnel(from, tiny());
    }
    assert_eq!(net.tunnels.carried.len(), 1);
    net.on_tunnel(from, tiny());
    assert_eq!(net.tunnels.carried.len(), 0);
}

#[tokio::test]
async fn the_host_refuses_what_makes_no_sense() {
    let (mut node, id, pks, rx) = stuck_host(&["bob", "carol", "old"]);
    let net = node.network_mut(&id).unwrap();
    let (bob, carol, old) = (pks[0], pks[1], pks[2]);
    net.tunnels.features.remove(&old);
    let from = PeerKind::Member(bob);
    let mut n = 0;
    let mut open = |net: &mut Network, peer| {
        n += 1;
        let mut tunnel = [0; 16];
        tunnel[0] = n;
        net.on_tunnel(from, WireMsg::TunnelOpen { room_id: id, tunnel, peer, data: vec![] });
    };
    for nobody in [[5; 32], old, bob] {
        open(net, nobody);
        let Some(WireMsg::TunnelClose { reason: 1, peer, .. }) = next(&rx[0]).await else {
            panic!()
        };
        assert_eq!(peer, nobody);
    }
    for _ in 0..MAX_PER_PAIR {
        open(net, carol);
    }
    assert!(next(&rx[0]).await.is_none());
    open(net, carol);
    assert!(matches!(next(&rx[0]).await, Some(WireMsg::TunnelClose { reason: 3, .. })));
    // Records for tunnels that aren't there go nowhere, and so does credit
    // from a member, and anything from one that never said it knows tunnels.
    let (room_id, tunnel, peer) = (id, [99; 16], carol);
    while next(&rx[1]).await.is_some() {}
    for m in [
        WireMsg::TunnelData { room_id, tunnel, peer, data: vec![1] },
        WireMsg::TunnelClose { room_id, tunnel, peer, reason: 0 },
        WireMsg::TunnelCredit { room_id, tunnel, peer, bytes: 1 << 20 },
    ] {
        assert!(net.on_tunnel(from, m).is_none());
    }
    let m = WireMsg::TunnelOpen { room_id, tunnel, peer, data: vec![] };
    assert!(net.on_tunnel(PeerKind::Member(old), m).is_none());
    assert!(next(&rx[1]).await.is_none());
    assert_eq!(net.tunnels.carried.len(), MAX_PER_PAIR);
    // One of them is gone: the other hears about each tunnel.
    let Role::Host { peers } = &mut net.role else { panic!() };
    peers.remove(&carol);
    net.sweep_tunnels();
    assert!(net.tunnels.carried.is_empty());
    for _ in 0..MAX_PER_PAIR {
        assert!(matches!(next(&rx[0]).await, Some(WireMsg::TunnelClose { reason: 1, .. })));
    }
}

// A hostile end.

fn ports() -> Arc<Ports> {
    Arc::default()
}

#[tokio::test]
async fn an_end_that_breaks_the_rules_loses_the_tunnel() {
    let data = |stream, n| Frame::Data { stream, bytes: vec![0; n] };
    let ports = ports();
    let mut l = ports.listen(5, "", Allow::Everyone).unwrap();
    // They opened the tunnel, so theirs are odd.
    let mux = |first: &[Frame]| {
        let m = Mux::new(false, [1; 32]);
        m.ready();
        first.iter().for_each(|f| m.on_frame(f.clone(), &ports).unwrap());
        m
    };
    let open = |stream| Frame::Open { stream, port: 5 };
    for (before, bad) in [
        (vec![], open(0)),
        (vec![], open(2)),
        (vec![open(3)], open(3)),
        (vec![open(3)], open(1)),
        (vec![], data(1, 1)),
        (vec![], Frame::Fin { stream: 2 }),
        (vec![open(1)], data(1, 1)),
        (vec![open(1)], Frame::Accept { stream: 1 }),
        (vec![open(1)], Frame::Credit { stream: 1, bytes: 1 }),
    ] {
        let m = mux(&before);
        assert_eq!(m.on_frame(bad.clone(), &ports), Err(Gone::Broken), "{before:?} {bad:?}");
    }
    while tokio::time::timeout(Duration::from_millis(5), l.accept()).await.is_ok() {}

    let up = || async {
        let m = mux(&[open(1)]);
        let s = l_accept(&ports, &m).await;
        (m, s)
    };
    async fn l_accept(ports: &Arc<Ports>, m: &Arc<Mux>) -> Stream {
        // Port 6 is only for this.
        let mut l = ports.listen(6, "", Allow::Everyone).unwrap();
        m.on_frame(Frame::Open { stream: 3, port: 6 }, ports).unwrap();
        l.accept().await.unwrap()
    }
    let (m, _s) = up().await;
    m.on_frame(data(3, 64 * 1024), &ports).unwrap();
    assert_eq!(m.on_frame(data(3, 1), &ports), Err(Gone::Broken), "past its credit");
    let (m, _s) = up().await;
    let more = Frame::Credit { stream: 3, bytes: u32::MAX };
    assert_eq!(m.on_frame(more, &ports), Err(Gone::Broken));
    let (m, _s) = up().await;
    m.on_frame(Frame::Fin { stream: 3 }, &ports).unwrap();
    assert_eq!(m.on_frame(data(3, 1), &ports), Err(Gone::Broken), "after its own end");

    // Asking for a lot is refused, not punished, up to a point.
    let m = mux(&[]);
    let mut stream = 1;
    let err = loop {
        if let Err(e) = m.on_frame(Frame::Open { stream, port: 9 }, &ports) {
            break e;
        }
        stream += 2;
    };
    assert!(err == Gone::Broken && stream as usize > 2 * MAX_STREAMS, "{stream}");
}

#[tokio::test]
async fn random_frames_never_panic_and_stay_within_bounds() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let ports = ports();
    echo(ports.listen(5, "", Allow::Everyone).unwrap());
    for seed in 0..300 {
        let rng = &mut StdRng::seed_from_u64(seed);
        let m = Mux::new(seed % 2 == 0, [1; 32]);
        m.ready();
        let mut mine = Vec::new();
        for _ in 0..200 {
            let stream = rng.gen_range(0..12);
            let f = match rng.gen_range(0..10) {
                0..=2 => Frame::Open { stream, port: rng.gen_range(4..6) },
                3 => Frame::Accept { stream },
                4..=5 => Frame::Data { stream, bytes: vec![0; rng.gen_range(0..40_000)] },
                6 => Frame::Credit { stream, bytes: rng.gen_range(0..100_000) },
                7 => Frame::Fin { stream },
                8 => Frame::Reset { stream, code: rng.gen() },
                _ => Frame::Alive,
            };
            // Broken rules end a real tunnel; here, see what they'd do next.
            let _ = m.on_frame(f, &ports);
            if rng.gen_bool(0.1) {
                mine.extend(m.open(5));
            }
            if rng.gen_bool(0.1) {
                mine.pop();
            }
            if rng.gen_bool(0.05) {
                tokio::task::yield_now().await;
            }
            while rng.gen_bool(0.5) && m.pop().is_some() {}
        }
        m.end(Gone::Broken);
        // Nobody is left hanging, and nothing more gets sent.
        for mut s in mine {
            let settled = async {
                let _ = s.opened().await;
                let _ = s.read_to_end(&mut Vec::new()).await;
                s.write_all(b"x").await
            };
            let res = tokio::time::timeout(Duration::from_secs(5), settled).await;
            assert!(res.expect("still waiting").is_err());
        }
    }
}

/// Speed through a host that is `ms` away (round trip), and how long a byte
/// takes there and back while a download is running:
/// `cargo test --release -p cxn --lib speed -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn speed() {
    for ms in [0, 20, 50, 150] {
        let a = node(true).await;
        let id = found(&a, false);
        let near = lock(&a).node.transport().advertised();
        let far = delayed(near, ms / 2).await;
        lock(&a).node.network_mut(&id).unwrap().addr = far;
        let b = enter(&a, &id, "bob", true).await;
        let c = enter(&a, &id, "carol", true).await;
        knows(&b, &id, "carol").await;
        println!("host {ms:3} ms away: {}", measure(&b, &c, &id).await);
    }
}

/// A download from carol to bob, and how long a small message takes meanwhile.
async fn measure(b: &Program, c: &Program, id: &RoomId) -> String {
    let carol = me(c, id);
    let mut l = listen(c, id, 1);
    tokio::spawn(async move {
        while let Some(mut s) = l.accept().await {
            tokio::spawn(async move {
                let junk = vec![7; 1 << 16];
                while s.write_all(&junk).await.is_ok() {}
            });
        }
    });
    echo(listen(c, id, 2));
    let mut ping = connect(b, id, &carol, 2).await.unwrap();
    let mut down = connect(b, id, &carol, 1).await.unwrap();
    let (mut got, started) = (0, Instant::now());
    let reader = tokio::spawn(async move {
        let mut buf = vec![0; 1 << 16];
        while started.elapsed() < Duration::from_secs(3) {
            got += down.read(&mut buf).await.unwrap();
        }
        got as f64 / started.elapsed().as_secs_f64() / 1e6
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (mut worst, mut sum, mut n) = (Duration::ZERO, Duration::ZERO, 0);
    while !reader.is_finished() && n < 40 {
        let t = Instant::now();
        ping.write_all(b"x").await.unwrap();
        ping.read_u8().await.unwrap();
        worst = worst.max(t.elapsed());
        sum += t.elapsed();
        n += 1;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let speed = reader.await.unwrap();
    format!("{speed:7.2} MB/s, ping {:?} (worst {worst:?})", sum / n)
}

/// A TCP proxy that delivers everything `ms` later.
async fn delayed(to: String, ms: u64) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((a, _)) = l.accept().await {
            let b = tokio::net::TcpStream::connect(&to).await.unwrap();
            let _ = (a.set_nodelay(true), b.set_nodelay(true));
            let ((ar, aw), (br, bw)) = (a.into_split(), b.into_split());
            for (mut r, mut w) in [(ar, bw), (br, aw)] {
                let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(100_000);
                tokio::spawn(async move {
                    let mut buf = vec![0; 1 << 16];
                    while let Ok(n @ 1..) = r.read(&mut buf).await {
                        let due = Instant::now() + Duration::from_millis(ms);
                        let _ = tx.send((due, buf[..n].to_vec())).await;
                    }
                });
                tokio::spawn(async move {
                    while let Some((due, d)) = rx.recv().await {
                        tokio::time::sleep_until(due.into()).await;
                        let _ = w.write_all(&d).await;
                    }
                });
            }
        }
    });
    addr
}

/// They took it, answered, and were gone before we looked.
#[tokio::test]
async fn a_quick_answer_still_counts() {
    let mux = mux::Mux::new(true, [1; 32]);
    mux.ready();
    let mut s = mux.open(80).unwrap();
    let ports = Ports::default();
    for f in [
        mux::Frame::Accept { stream: 1 },
        mux::Frame::Data { stream: 1, bytes: b"answer".to_vec() },
        mux::Frame::Fin { stream: 1 },
        mux::Frame::Reset { stream: 1, code: mux::CANCELLED },
    ] {
        mux.on_frame(f, &ports).unwrap();
    }
    s.opened().await.unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, b"answer");
}
