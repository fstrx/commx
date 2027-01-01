//! Datagrams: what arrives is what was sent, by whom, once and in time. The
//! rest may only be missing.

use super::super::dgram::{self, Dgrams, BURST, BURST_IN, LEFT, QUEUE};
use super::super::end::unused;
use super::direct::Town;
use super::*;
use crate::fading::Fading;
use crate::udp::{UdpPath, Via};
use commx_core::wire::DATAGRAMS;
use tokio::net::UdpSocket;

const L: Life = Life::Second;

fn ends(direct: bool) -> (Dgrams, Dgrams) {
    let new = |opener| Dgrams::new(&[1; 16], &[2; 16], &[3; 32], opener, direct);
    (new(true), new(false))
}

fn number(d: &[u8]) -> u64 {
    u64::from_be_bytes(d[..8].try_into().unwrap())
}

#[test]
fn one_opens_only_as_it_was_sent_and_only_once() {
    let (a, b) = ends(false);
    let d = a.seal(L, (7, 9), b"hello").unwrap();
    for i in 0..d.len() {
        let mut bad = d.clone();
        bad[i] ^= 1;
        assert!(b.open(L, &bad).is_none(), "byte {i}");
        assert!(b.open(L, &d[..i]).is_none(), "cut at {i}");
    }
    assert!(b.open(Life::Ms50, &d).is_none(), "the host says it's more urgent");
    assert!(a.open(L, &d).is_none(), "sent back to where it's from");
    for (id, tunnel) in [([9; 16], [2; 16]), ([1; 16], [9; 16])] {
        let other = Dgrams::new(&id, &tunnel, &[3; 32], false, false);
        assert!(other.open(L, &d).is_none(), "another network, or tunnel");
    }
    assert_eq!(b.open(L, &d), Some((9, 7, b"hello".to_vec())));
    assert!(b.open(L, &d).is_none(), "twice");

    // Late is fine, too late isn't: the key before the last is gone.
    let some: Vec<_> = (1..1100).map(|_| a.seal(L, (1, 1), b"").unwrap()).collect();
    assert!(b.open(L, &some[1098]).is_some());
    for d in &some {
        assert_eq!(b.open(L, d).is_some(), (512..1099).contains(&number(d)), "{}", number(d));
    }
}

#[test]
fn sizes_say_little_and_have_a_limit() {
    let (a, b) = ends(false);
    let mut sizes = HashSet::new();
    for n in 0..=MAX_DATAGRAM {
        let data = noise(n);
        let d = a.seal(L, (u16::MAX, u16::MAX), &data).unwrap();
        sizes.insert(d.len());
        assert_eq!(b.open(L, &d).unwrap().2, data);
    }
    let mut sizes: Vec<_> = sizes.into_iter().collect();
    sizes.sort();
    assert_eq!(sizes, [152, 280, 536, 1048, 1232]);
    assert_eq!(a.seal(L, (1, 1), &noise(MAX_DATAGRAM + 1)), Err(Gone::TooBig));
    // The biggest gets through the UDP path.
    let out = Fading::new(1);
    let mut path = UdpPath::new(&[7; 32], true, Some("127.0.0.1:1".parse().unwrap()), out.clone());
    path.last_rx = Some(Instant::now());
    path.send_dgram([1; 16], [2; 32], L, vec![0; 1232]);
    let sent = futures(out.next()).unwrap().1.len();
    assert!((1300..=1346).contains(&sent), "{sent}");
}

/// The result of something that needs no waiting.
fn futures<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
}

#[test]
fn keys_move_on_and_a_forgery_moves_nothing() {
    let (a, b) = ends(false);
    let first = a.seal(L, (1, 1), b"x").unwrap();
    let mut last = Vec::new();
    for _ in 0..3 * 512 {
        last = a.seal(L, (1, 1), b"x").unwrap();
    }
    assert_eq!(number(&last), 3 * 512);
    assert!(b.open(L, &last).is_some(), "follows three keys on");
    assert!(b.open(L, &first).is_none(), "and that one is gone");

    let far = |n: u64| {
        let mut d = last.clone();
        d[..8].copy_from_slice(&(n * 512).to_be_bytes());
        d
    };
    // Made before the forgeries: sealing this many may take a second itself.
    let next = a.seal(L, (1, 1), b"x").unwrap();
    let mut ahead = Vec::new();
    for _ in 0..10 * 512 {
        ahead = a.seal(L, (1, 1), b"x").unwrap();
    }
    assert!(b.open(L, &far(5)).is_none());
    assert!(b.open(L, &far(1 << 50)).is_none());
    assert!(b.open(L, &far(20)).is_none());
    assert!(b.open(L, &next).is_some(), "as if nothing happened");
    // A real one from far ahead has to wait: the forged one used up our time.
    assert!(b.open(L, &ahead).is_none());
    std::thread::sleep(Duration::from_millis(1050));
    assert!(b.open(L, &ahead).is_some());
}

#[test]
fn keys_age() {
    let (a, b) = ends(false);
    assert!(b.open(L, &a.seal(L, (1, 1), b"x").unwrap()).is_some());
    a.age(Duration::from_secs(31));
    let d = a.seal(L, (1, 1), b"x").unwrap();
    assert_eq!(number(&d), 512, "the next key's first");
    assert!(b.open(L, &d).is_some());
    assert_eq!(number(&a.seal(L, (1, 1), b"x").unwrap()), 513, "which is new now");
}

#[test]
fn the_window_is_what_a_list_would_be() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let rng = &mut StdRng::seed_from_u64(5);
    let (a, b) = ends(false);
    let all: Vec<_> = (0..6000).map(|_| a.seal(L, (1, 1), b"").unwrap()).collect();
    let (mut seen, mut top) = (HashSet::new(), 0u64);
    for _ in 0..20_000 {
        let jump = if rng.gen_range(0..200) == 0 { 1400 } else { 3 };
        let n = (top + rng.gen_range(0..=jump)).saturating_sub(rng.gen_range(0..1200)).min(5999);
        let n = if rng.gen() { n } else { (top + 1).min(5999) };
        // The key before the current one is the last we have.
        let known = n / 512 + 1 >= top / 512;
        let fine = known && n + 1024 > top && !seen.contains(&n);
        assert_eq!(b.open(L, &all[n as usize]).is_some(), fine, "{n} after {top}");
        if fine {
            seen.insert(n);
            top = top.max(n);
        }
    }
    assert!(top > 5000);
}

#[test]
fn a_tunnel_stays_as_long_as_datagrams_use_it() {
    let now = Instant::now() + Duration::from_secs(1000);
    let ago = |s| now - Duration::from_secs(s);
    assert!(!unused(now, ago(299), None, false));
    assert!(unused(now, ago(301), None, false));
    assert!(!unused(now, ago(900), Some(ago(299)), false));
    assert!(unused(now, ago(900), Some(ago(301)), false));
    assert!(!unused(now, ago(299), Some(ago(301)), false));
    // An old one until they've moved to the next.
    assert!(unused(now, ago(0), None, true));
    assert!(!unused(now, ago(0), Some(now - LEFT), true));
    assert!(unused(now, ago(0), Some(ago(11)), true));
}

// Between nodes.

/// With UDP on the same port.
async fn udp_node() -> Program {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = tcp.local_addr().unwrap();
        let Ok(udp) = UdpSocket::bind(at).await else { continue };
        let mut node = Node::new(Arc::new(Transport::tcp(at.to_string())));
        node.allow_tunnels();
        let p = Arc::new(Mutex::new(Prog { node, seen: Vec::new() }));
        crate::node::start(&p, Some(tcp), Some(udp));
        return p;
    }
}

pub(super) async fn join(a: &Program, id: &RoomId, name: &str, p: &Program) {
    let code = lock(a).node.make_invite(id, None, None).unwrap();
    let me = Arc::new(Identity::generate(name));
    crate::join::join(p, me, Invite::decode(&code).unwrap(), None, || ()).await.unwrap();
}

pub(super) fn take(p: &Program, id: &RoomId, port: u16) -> Inbox {
    lock(p).node.take_dgrams(id, port, "", Allow::Everyone).unwrap()
}

pub(super) async fn send(
    p: &Program,
    id: &RoomId,
    to: &Program,
    port: u16,
    b: &[u8],
) -> Result<(), Gone> {
    dgram::send(p, id, &me(to, id), (40, port), L, b).await
}

pub(super) async fn soon(l: &Inbox) -> Option<Datagram> {
    tokio::time::timeout(Duration::from_millis(500), l.next()).await.ok().flatten()
}

fn is_udp(p: &Program, id: &RoomId, who: &[u8; 32]) -> bool {
    match &lock(p).node.network(id).unwrap().role {
        Role::Host { peers } => peers[who].has_udp(),
        Role::Member { host } => host.has_udp(),
    }
}

#[tokio::test]
async fn everyone_reaches_everyone_with_and_without_udp() {
    for udp in [false, true] {
        let (a, b, c, id) = if udp {
            let (a, b, c) = (udp_node().await, udp_node().await, udp_node().await);
            let id = found(&a, false);
            join(&a, &id, "bob", &b).await;
            join(&a, &id, "carol", &c).await;
            knows(&b, &id, "carol").await;
            let host = me(&a, &id);
            until(|| is_udp(&b, &id, &host) && is_udp(&c, &id, &host)).await;
            (a, b, c, id)
        } else {
            three().await
        };
        // What goes over TCP, the writer's queue knows.
        for (from, to) in [(&a, &b), (&b, &a), (&b, &c), (&c, &b)] {
            let l = take(to, &id, 5);
            for n in [0, 5, MAX_DATAGRAM] {
                let data = noise(n);
                send(from, &id, to, 5, &data).await.unwrap();
                let want = Datagram { from: me(from, &id), port: 40, bytes: data };
                assert_eq!(soon(&l).await, Some(want), "udp: {udp}, {n} bytes");
            }
        }
        assert_eq!(is_udp(&b, &id, &me(&a, &id)), udp);
        assert_eq!(send(&a, &id, &a, 5, b"").await, Err(Gone::Unreachable), "to ourselves");
        assert_eq!(send(&a, &id, &b, 5, &[0; 1201]).await, Err(Gone::TooBig));
    }
}

#[tokio::test]
async fn ports_are_for_whom_they_are_for() {
    let (a, b, c, id) = three().await;
    let only = Allow::Only([me(&b, &id)].into());
    let l = lock(&c).node.take_dgrams(&id, 5, "game", only).unwrap();
    assert!(lock(&c).node.take_dgrams(&id, 5, "", Allow::Everyone).is_none(), "taken");
    let _tcp = listen(&c, &id, 5);
    send(&a, &id, &c, 5, b"alice").await.unwrap();
    send(&b, &id, &c, 6, b"wrong port").await.unwrap();
    send(&b, &id, &c, 5, b"bob").await.unwrap();
    assert_eq!(soon(&l).await.unwrap().bytes, b"bob");
    assert_eq!(soon(&l).await, None);

    // Any port, which isn't anybody's business.
    let free = take(&c, &id, 0);
    assert!(free.port() >= 49152);
    let ports = lock(&c).node.ports(&id).unwrap();
    assert_eq!(ports.list(&me(&a, &id)), [(5, false, "".into())]);
    let bobs = [(5, false, "".into()), (5, true, "game".into())];
    assert_eq!(ports.list(&me(&b, &id)), bobs);

    drop(l);
    assert_eq!(ports.list(&me(&b, &id)).len(), 1);
    let again = take(&c, &id, 5);
    lock(&c).node.end(&id, "done", true);
    assert_eq!(tokio::time::timeout(Duration::from_secs(1), again.next()).await, Ok(None));
}

#[tokio::test]
async fn a_host_that_meddles_can_only_lose_some() {
    let (a, b, c, id) = three().await;
    let l = take(&c, &id, 5);
    echo(listen(&c, &id, 5));
    let (alice, bob, carol) = (me(&a, &id), me(&b, &id), me(&c, &id));
    send(&b, &id, &c, 5, b"0").await.unwrap();
    assert_eq!(soon(&l).await.unwrap().bytes, b"0");
    let at_alice = take(&a, &id, 5);
    let mut n = 0;
    let mut first = None;
    lock(&a).node.network_mut(&id).unwrap().tunnels.meddle = Some(Box::new(move |_, who, m| {
        let to = if who == bob { carol } else { bob };
        let WireMsg::TunnelDgram { room_id, tunnel, peer, life, data } = m.clone() else {
            return vec![(who, to, m)];
        };
        n += 1;
        let with = |life, data| WireMsg::TunnelDgram { room_id, tunnel, peer, life, data };
        let ok = (who, to, m.clone());
        first.get_or_insert(m.clone());
        match n {
            1 => vec![],
            2 => vec![ok.clone(), ok],
            3 => vec![(who, to, with(0, data))],
            4 => {
                let mut bad = data.clone();
                bad[20] ^= 1;
                vec![(who, to, with(life, bad)), ok]
            }
            5 => vec![(who, to, with(life, noise(data.len()))), ok],
            // Back to bob, in carol's name.
            6 => vec![(carol, bob, m)],
            // As if it were from alice.
            7 => vec![(alice, carol, m)],
            8 => vec![(who, to, first.take().unwrap()), ok],
            _ => vec![ok],
        }
    }));
    for i in 1..=9 {
        send(&b, &id, &c, 5, &[i]).await.unwrap();
    }
    let mut got = Vec::new();
    while let Some(d) = soon(&l).await {
        assert_eq!(d.from, bob);
        got.push(d.bytes[0]);
    }
    // The first is still good the only time it arrives.
    assert_eq!(got, [2, 4, 5, 1, 8, 9]);
    assert_eq!(soon(&at_alice).await, None);
    // The tunnel has nothing to do with it.
    let s = connect(&b, &id, &carol, 5).await.unwrap();
    assert_eq!(there_and_back(s, b"fine").await.unwrap(), b"fine");
}

#[tokio::test]
async fn those_who_do_not_know_datagrams_never_see_one() {
    // A host that carries tunnels, but no datagrams.
    let (a, b, c, id) = three().await;
    let _l = take(&c, &id, 5);
    let alice = me(&a, &id);
    lock(&b).node.network_mut(&id).unwrap().tunnels.features.insert(alice, TUNNELS);
    assert_eq!(send(&b, &id, &c, 5, b"x").await, Err(Gone::Off));
    // And from a member who never said they do, the host takes none.
    let bob = me(&b, &id);
    lock(&b).node.network_mut(&id).unwrap().tunnels.features.insert(alice, TUNNELS | DATAGRAMS);
    send(&b, &id, &a, 5, b"x").await.unwrap();
    let l = take(&a, &id, 5);
    lock(&a).node.network_mut(&id).unwrap().tunnels.features.insert(bob, TUNNELS);
    let never = |p: &Program| lock(p).node.network(&id).unwrap().never_dgrams();
    assert!(!never(&a) && !never(&b), "only what the host knows counts for all");
    lock(&b).node.network_mut(&id).unwrap().tunnels.features.insert(alice, TUNNELS);
    assert!(never(&b));
    lock(&b).node.network_mut(&id).unwrap().tunnels.features.remove(&alice);
    assert!(!never(&b), "we don't know yet");
    lock(&b).node.network_mut(&id).unwrap().tunnels.features.insert(alice, TUNNELS | DATAGRAMS);
    send(&b, &id, &a, 5, b"x").await.unwrap();
    assert_eq!(soon(&l).await, None);
}

/// What an end from before datagrams says still reads well, and means no.
#[test]
fn an_older_hello_says_nothing_about_them() {
    let greeting = Greeting { next_seq: u64::MAX, head: [255; 32], members: [255; 32] };
    let mut old = postcard::to_allocvec(&(vec![255u8; 64], &greeting)).unwrap();
    // There's always padding: without any it would be cut short.
    assert!(old.len() + 16 + 96 < 256);
    old.resize(256 - 16 - 96, 0);
    let hello: Hello = postcard::from_bytes(&old).unwrap();
    assert_eq!((hello.features, hello.greeting), (0, greeting));
}

#[tokio::test]
async fn an_older_member_is_told_apart_from_a_silent_one() {
    let (a, b, _c, id) = three().await;
    let old = node(true).await;
    lock(&old).node.features = TUNNELS;
    join(&a, &id, "dave", &old).await;
    knows(&b, &id, "dave").await;
    let _l = take(&old, &id, 5);
    assert_eq!(send(&b, &id, &old, 5, b"x").await, Err(Gone::Off));
    assert_eq!(send(&a, &id, &old, 5, b"x").await, Err(Gone::Off));
    assert_eq!(send(&old, &id, &b, 5, b"x").await, Err(Gone::Off));
    // Everything else works.
    echo(listen(&old, &id, 1));
    let s = connect(&b, &id, &me(&old, &id), 1).await.unwrap();
    assert_eq!(there_and_back(s, b"fine").await.unwrap(), b"fine");
}

/// A direct link takes a moment to close, and whoever is at the other end may
/// be a member no more.
#[tokio::test]
async fn nothing_gets_in_once_a_tunnel_is_over() {
    let (theirs, ours) = ends(true);
    let ports = ports();
    let l = ports.take_dgrams(5, "", Allow::Everyone).unwrap();
    let m = Mux::new(false, [1; 32]);
    let _ = m.dgrams.set(ours);
    let say = || m.on_dgram(&ports, L as u8, &theirs.seal(L, (1, 5), b"x").unwrap());
    say();
    assert_eq!(soon(&l).await, None, "not agreed yet");
    m.ready();
    say();
    assert!(soon(&l).await.is_some());
    m.end(Gone::Unreachable);
    say();
    assert_eq!(soon(&l).await, None);
}

// What the host does with them.

fn sealed(n: usize) -> Vec<u8> {
    noise(8 + n + 16)
}

async fn queued(rx: &LaneRx) -> Option<(WireMsg, usize)> {
    let m = tokio::time::timeout(Duration::from_millis(20), rx.4.next()).await.ok()??;
    let WireMsg::TunnelDgram { data, .. } = &*m else { panic!() };
    Some(((*m).clone(), data.len()))
}

#[tokio::test]
async fn the_host_passes_on_what_is_in_time_and_within_the_limit() {
    let (mut node, id, pks, rx) = stuck_host(&["bob", "carol", "old"]);
    let net = node.network_mut(&id).unwrap();
    let (bob, carol, old) = (pks[0], pks[1], pks[2]);
    for pk in [bob, carol] {
        net.tunnels.features.insert(pk, TUNNELS | DATAGRAMS);
    }
    let from = PeerKind::Member(bob);
    let t = [7; 16];
    // No tunnel, no datagrams.
    net.on_dgram(from, (t, carol), 3, sealed(128));
    assert!(queued(&rx[1]).await.is_none());
    for (peer, tunnel) in [(carol, t), (old, [8; 16])] {
        net.on_tunnel(from, WireMsg::TunnelOpen { room_id: id, tunnel, peer, data: vec![] });
    }
    net.on_dgram(from, (t, carol), 3, sealed(128));
    let Some((WireMsg::TunnelDgram { peer, life, .. }, _)) = queued(&rx[1]).await else { panic!() };
    assert_eq!((peer, life), (bob, 3), "the sender is who sent it");

    // Nothing an honest member sends, or not to this one.
    for (life, n) in [(4, 128), (3, 127), (3, 0), (3, 1040), (3, 5000)] {
        net.on_dgram(from, (t, carol), life, sealed(n));
    }
    net.on_dgram(from, (t, carol), 3, vec![]);
    net.on_dgram(from, ([8; 16], old), 3, sealed(128));
    net.on_dgram(PeerKind::Member(old), ([8; 16], bob), 3, sealed(128));
    for r in &rx {
        assert!(queued(r).await.is_none());
    }

    // The short-lived are gone by the time the link is free.
    net.on_dgram(from, (t, carol), 0, sealed(128));
    net.on_dgram(from, (t, carol), 3, sealed(256));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(queued(&rx[1]).await.unwrap().1, 280);
    assert!(queued(&rx[1]).await.is_none());

    // A flood: so much and no more, and it's bob's alone.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let flood: Vec<_> = (0..500).map(|_| sealed(1024)).collect();
    let start = Instant::now();
    flood.into_iter().for_each(|d| net.on_dgram(from, (t, carol), 3, d));
    let most = (BURST_IN + dgram::RATE * start.elapsed().as_secs_f64()) as usize;
    let mut sum = 0;
    while let Some((_, n)) = queued(&rx[1]).await {
        sum += n;
    }
    assert!((BURST_IN as usize - 2000..=most).contains(&sum), "{sum} of {most}");
    net.on_dgram(PeerKind::Member(carol), (t, bob), 3, sealed(128));
    assert!(queued(&rx[0]).await.is_some());
}

#[tokio::test]
async fn a_full_queue_loses_the_oldest() {
    let (mut node, id, pks, rx) = stuck_host(&["bob"]);
    let net = node.network_mut(&id).unwrap();
    let Role::Host { peers } = &net.role else { panic!() };
    for i in 0..QUEUE as u32 + 10 {
        peers[&pks[0]].send_dgram(id, [0; 16], [0; 32], L, i.to_be_bytes().to_vec());
    }
    let Some((WireMsg::TunnelDgram { data, .. }, _)) = queued(&rx[0]).await else { panic!() };
    assert_eq!(data, 10u32.to_be_bytes());
}

#[tokio::test]
async fn we_do_not_send_too_much_either() {
    let (_a, b, c, id) = three().await;
    let l = take(&c, &id, 5);
    send(&b, &id, &c, 5, b"x").await.unwrap();
    soon(&l).await.unwrap();
    let mut sent = 0;
    let why = loop {
        match send(&b, &id, &c, 5, &[0; 1000]).await {
            Ok(()) => sent += 1048,
            Err(e) => break e,
        }
        assert!(sent < 1 << 20);
    };
    assert_eq!(why, Gone::TooFast);
    assert!(sent as f64 > BURST * 0.9);
    // It passes.
    tokio::time::sleep(Duration::from_millis(50)).await;
    send(&b, &id, &c, 5, b"x").await.unwrap();
}

/// Without a host, the one it's for has to watch the limit.
#[test]
fn on_a_direct_link_the_receiver_counts() {
    let (a, b) = ends(true);
    let all: Vec<_> = (0..1000).map(|_| a.seal(L, (1, 1), &[0; 1000]).unwrap()).collect();
    let start = Instant::now();
    let got = all.iter().filter(|d| b.open(L, d).is_some()).count() as f64 * 1048.0;
    // Some more while it takes, which may be long on a busy machine.
    let most = BURST_IN + dgram::RATE * start.elapsed().as_secs_f64();
    assert!((BURST_IN - 2000.0..=most).contains(&got), "{got} of {most}");
}

#[tokio::test]
async fn an_old_tunnel_is_replaced_without_a_gap() {
    let (_a, b, c, id) = three().await;
    let l = take(&c, &id, 5);
    send(&b, &id, &c, 5, b"x").await.unwrap();
    soon(&l).await.unwrap();
    let ends =
        || lock(&b).node.network(&id).unwrap().tunnels.ends.keys().copied().collect::<Vec<_>>();
    let before = ends();
    lock(&b).node.network(&id).unwrap().tunnels.ends[&before[0]].mux.retire();
    let start = Instant::now();
    send(&b, &id, &c, 5, b"at once").await.unwrap();
    assert!(start.elapsed() < Duration::from_millis(20));
    assert_eq!(soon(&l).await.unwrap().bytes, b"at once");
    assert_eq!(ends().len(), 2);
    until(|| {
        let p = lock(&b);
        let t = &p.node.network(&id).unwrap().tunnels;
        t.ends.values().all(|e| e.mux.phase() == Phase::Ready)
    })
    .await;
    send(&b, &id, &c, 5, b"y").await.unwrap();
    assert_eq!(soon(&l).await.unwrap().bytes, b"y");
    assert_eq!(ends().len(), 2, "no more than needed");
    // The old one stays for what's on its way.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(ends().len(), 2);
}

// Without the host.

#[tokio::test]
async fn direct_links_carry_them_over_udp_or_not() {
    // `shut`: nobody can be reached, so they have to knock.
    for (udp, shut) in [(true, false), (false, false), (true, true), (false, true)] {
        let t = if shut { Town::shut(udp).await } else { Town::with_udp(udp).await };
        let l = take(&t.c, &t.id, 5);
        let back = take(&t.b, &t.id, 5);
        t.to_carol(5).await.err().unwrap();
        until(|| t.direct()).await;
        let (bob, carol) = (me(&t.b, &t.id), me(&t.c, &t.id));
        let path = |p: &Program, who| {
            let mut p = lock(p);
            let node = &mut p.node;
            let net = node.nets.get_mut(&t.id).unwrap();
            let ends: Vec<_> = net.tunnels.ends.keys().filter(|k| k.0 == who).copied().collect();
            ends.iter().any(|e| net.tunnels.direct_udp(e).is_some_and(|u| u.fresh()))
        };
        if udp {
            until(|| path(&t.b, carol) && path(&t.c, bob)).await;
        }
        let before = t.dgrams();
        for i in 0..20 {
            send(&t.b, &t.id, &t.c, 5, &[i]).await.unwrap();
            assert_eq!(soon(&l).await.unwrap().bytes, [i]);
            send(&t.c, &t.id, &t.b, 5, &[i]).await.unwrap();
            assert_eq!(soon(&back).await.unwrap().bytes, [i]);
        }
        assert_eq!(t.dgrams(), before, "the host saw some");
        assert_eq!(path(&t.b, carol), udp);
        if shut {
            continue;
        }

        // The link is cut, and the game goes on.
        t.cut();
        let mut n = 0;
        while soon(&l).await.is_none() {
            n += 1;
            assert!(n < 20);
            let _ = send(&t.b, &t.id, &t.c, 5, b"again").await;
        }
    }
}

/// The path is a direct link's, but the datagram names some other tunnel.
#[tokio::test]
async fn a_direct_path_is_for_its_own_tunnel_only() {
    let t = Town::with_udp(true).await;
    let l = take(&t.c, &t.id, 5);
    t.to_carol(5).await.err().unwrap();
    until(|| t.direct()).await;
    let paths = |p: &Program| {
        let p = lock(p);
        let v = p.node.udp_index.values().filter(|(_, v)| matches!(v, Via::Direct(..)));
        v.count()
    };
    assert_eq!((paths(&t.b), paths(&t.c)), (1, 1));
    // Carol's end that leads through the host, reached on the direct path.
    let bob = me(&t.b, &t.id);
    {
        let (mut p, q) = (lock(&t.c), lock(&t.b));
        let net = p.node.network(&t.id).unwrap();
        let (at, _) = net.tunnels.ends.iter().find(|(_, e)| !e.direct()).unwrap();
        let (tunnel, carol) = (at.1, net.my_pk());
        let ends = &q.node.network(&t.id).unwrap().tunnels.ends;
        let seal = || ends[&(carol, tunnel)].mux.dgrams.get().unwrap().seal(L, (1, 5), b"x");
        net.on_direct_dgram(&(bob, tunnel), L as u8, &seal().unwrap());
        // And the other way around, through the host for the direct one.
        let (at, _) = net.tunnels.ends.iter().find(|(_, e)| e.direct()).unwrap();
        let direct = at.1;
        let d = ends[&(carol, direct)].mux.dgrams.get().unwrap().seal(L, (1, 5), b"x").unwrap();
        let net = p.node.network_mut(&t.id).unwrap();
        net.on_dgram(PeerKind::Host, (direct, bob), L as u8, d);
    }
    assert_eq!(soon(&l).await, None);
    assert_eq!(soon(&l).await, None);
    lock(&t.b).node.allow_direct(&t.id, false);
    until(|| paths(&t.b) == 0).await;
}

#[tokio::test]
async fn garbage_goes_nowhere() {
    use rand::Rng;
    let (a, b, _c, id) = three().await;
    let l = take(&a, &id, 5);
    send(&b, &id, &a, 5, b"x").await.unwrap();
    soon(&l).await.unwrap();
    let bob = me(&b, &id);
    {
        let mut p = lock(&a);
        let net = p.node.network_mut(&id).unwrap();
        let (who, tunnel) = *net.tunnels.ends.keys().next().unwrap();
        let alice = net.my_pk();
        assert_eq!(who, bob);
        for i in 0..5000 {
            let n = [152, 280, 536, 1048, 1232, i % 1500][i % 6];
            let life = rand::thread_rng().gen_range(0..6);
            net.on_dgram(PeerKind::Member(bob), (tunnel, alice), life, noise(n));
            net.on_direct_dgram(&(bob, tunnel), life, &noise(n));
        }
    }
    assert_eq!(soon(&l).await, None);
    assert!(lock(&a).seen.is_empty());
}

// How good it is.

/// A way to `to` as the internet has them: everything arrives `ms` later, one
/// packet in `lose` doesn't, and TCP gets only so many bytes a second. A
/// packet that TCP loses holds up the rest for a round trip.
async fn internet(to: String, ms: u64, lose: u32, rate: f64) -> String {
    use rand::Rng;
    let lost = move || rand::thread_rng().gen_ratio(1, lose);
    let delay = Duration::from_millis(ms);
    let (tcp, udp) = loop {
        let l = tokio::net::TcpSocket::new_v4().unwrap();
        // Little: whatever waits should do it where it's sent.
        l.set_recv_buffer_size(16 * 1024).unwrap();
        l.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let l = l.listen(16).unwrap();
        if let Ok(u) = UdpSocket::bind(l.local_addr().unwrap()).await {
            break (l, Arc::new(u));
        }
    };
    let addr = tcp.local_addr().unwrap().to_string();
    let there = to.clone();
    tokio::spawn(async move {
        while let Ok((a, _)) = tcp.accept().await {
            let b = tokio::net::TcpStream::connect(&there).await.unwrap();
            let _ = (a.set_nodelay(true), b.set_nodelay(true));
            let ((ar, aw), (br, bw)) = (a.into_split(), b.into_split());
            for (mut r, mut w) in [(ar, bw), (br, aw)] {
                let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(100_000);
                tokio::spawn(async move {
                    let mut buf = vec![0; 1400];
                    let (mut free, mut last) = (Instant::now(), Instant::now());
                    while let Ok(n @ 1..) = r.read(&mut buf).await {
                        let again = if lost() { 2 * delay } else { Duration::ZERO };
                        last = last.max(Instant::now() + delay + again);
                        let _ = tx.send((last, buf[..n].to_vec())).await;
                        free = free.max(Instant::now()) + Duration::from_secs_f64(n as f64 / rate);
                        // The clock isn't good enough for single packets.
                        if free > Instant::now() + Duration::from_millis(3) {
                            tokio::time::sleep_until(free.into()).await;
                        }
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
    tokio::spawn(async move {
        let mut ways: HashMap<_, Arc<UdpSocket>> = HashMap::new();
        let mut buf = [0; 2000];
        while let Ok((n, from)) = udp.recv_from(&mut buf).await {
            let way = match ways.get(&from) {
                Some(w) => w.clone(),
                None => {
                    let w = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    w.connect(&to).await.unwrap();
                    ways.insert(from, w.clone());
                    let (w2, udp) = (w.clone(), udp.clone());
                    tokio::spawn(async move {
                        let mut buf = [0; 2000];
                        while let Ok(n) = w2.recv(&mut buf).await {
                            let (d, udp) = (buf[..n].to_vec(), udp.clone());
                            if !lost() {
                                tokio::spawn(async move {
                                    tokio::time::sleep(delay).await;
                                    let _ = udp.send_to(&d, from).await;
                                });
                            }
                        }
                    });
                    w
                }
            };
            let d = buf[..n].to_vec();
            if !lost() {
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = way.send(&d).await;
                });
            }
        }
    });
    addr
}

/// What a game gets that sends its state 64 times a second through the host:
/// `cargo test --release -p cxn --lib a_game -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_game_far_away() {
    let mut all = tokio::task::JoinSet::new();
    for (n, (udp, download)) in
        [(true, false), (true, true), (false, false), (false, true)].into_iter().enumerate()
    {
        all.spawn(async move { (n, one_game(udp, download).await) });
    }
    let mut lines: Vec<_> = all.join_all().await;
    lines.sort();
    lines.iter().for_each(|(_, l)| println!("{l}"));
}

async fn one_game(udp: bool, download: bool) -> String {
    let (a, b, c) = if udp {
        (udp_node().await, udp_node().await, udp_node().await)
    } else {
        (node(true).await, node(true).await, node(true).await)
    };
    let id = found(&a, false);
    let near = lock(&a).node.transport().advertised();
    // 50 ms to the host and back, 1% lost, 2 MB/s.
    let far = internet(near, 25, 100, 2e6).await;
    lock(&a).node.network_mut(&id).unwrap().addr = far;
    join(&a, &id, "bob", &b).await;
    join(&a, &id, "carol", &c).await;
    knows(&b, &id, "carol").await;
    let (host, carol) = (me(&a, &id), me(&c, &id));
    until(|| is_udp(&b, &id, &host) == udp && is_udp(&c, &id, &host) == udp).await;
    let l = take(&c, &id, 5);
    if download {
        let mut files = listen(&c, &id, 1);
        tokio::spawn(async move {
            let mut s = files.accept().await.unwrap();
            let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
        });
        let mut up = connect(&b, &id, &carol, 1).await.unwrap();
        tokio::spawn(async move { while up.write_all(&[7; 1 << 16]).await.is_ok() {} });
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    let start = Instant::now();
    let total = 64 * 8u32;
    let (b2, id2) = (b.clone(), id);
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_micros(15_625));
        for _ in 0..total {
            t.tick().await;
            let now = start.elapsed().as_micros() as u64;
            let _ = dgram::send(&b2, &id2, &carol, (5, 5), Life::Ms100, &now.to_be_bytes()).await;
        }
    });
    let mut took = Vec::new();
    while let Ok(Some(d)) = tokio::time::timeout(Duration::from_secs(1), l.next()).await {
        let sent = u64::from_be_bytes(d.bytes.try_into().unwrap());
        took.push((start.elapsed().as_micros() as u64 - sent) as f64 / 1000.0);
    }
    took.sort_by(f64::total_cmp);
    let at = |p: f64| took[((took.len() - 1) as f64 * p) as usize];
    let (kind, load) =
        (if udp { "UDP" } else { "TCP" }, if download { "download" } else { "quiet" });
    let share = 100.0 * took.len() as f64 / total as f64;
    let (half, most, worst) = (at(0.5), at(0.99), at(1.0));
    format!("{kind} {load:8} {share:5.1}% arrived, half within {half:.0} ms, 99% {most:.0} ms, all {worst:.0} ms")
}
