//! Links without the host: who gets one, what happens when they break, and
//! what a member can do with someone else's address or ticket.

use super::super::direct::{self, Direct, Knock, Reach};
use super::*;
use tokio::net::TcpStream;

/// The way to someone's node: counts who takes it, and can be cut.
#[derive(Clone)]
struct Road {
    addr: String,
    taken: Arc<AtomicU32>,
    cars: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Road {
    async fn to(to: String) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let road = Self { addr, taken: Arc::default(), cars: Arc::default() };
        let r = road.clone();
        tokio::spawn(async move {
            while let Ok((mut a, _)) = l.accept().await {
                r.taken.fetch_add(1, Ordering::SeqCst);
                let to = to.clone();
                let car = tokio::spawn(async move {
                    let mut b = TcpStream::connect(to).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                });
                r.cars.lock().unwrap().push(car.abort_handle());
            }
        });
        road
    }

    fn taken(&self) -> u32 {
        self.taken.load(Ordering::SeqCst)
    }

    fn cut(&self) {
        self.cars.lock().unwrap().drain(..).for_each(|c| c.abort());
    }
}

/// Nobody answers there.
async fn dead_end() -> String {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string()
}

pub(super) struct Town {
    pub a: Program,
    pub b: Program,
    pub c: Program,
    pub id: RoomId,
    /// To bob, and to carol.
    roads: [Road; 2],
    /// Bytes the host carried.
    seen: Arc<AtomicU32>,
    /// Datagrams it carried.
    dgrams: Arc<AtomicU32>,
}

impl Town {
    /// alice hosts; bob and carol are in, and both want direct links. `open`:
    /// can bob be reached, and carol?
    async fn new(open: [bool; 2], resume: bool) -> Self {
        Self::far(open, resume, 0).await
    }

    /// With bob and carol `ms` away from everyone.
    async fn far(open: [bool; 2], resume: bool, ms: u64) -> Self {
        Self::made(open, resume, ms, false, 0, |_, t| t).await
    }

    /// Nobody can be reached, but both know how to knock. Everywhere else
    /// carol doesn't, or that would sometimes be faster than the road.
    pub async fn shut(udp: bool) -> Self {
        Self::made([false; 2], false, 0, udp, KNOCKS, |_, t| t.no_udp()).await
    }

    /// The same, but it only works over UDP. Who tells bob and carol where
    /// they're seen?
    pub async fn only_udp(stun: [Option<SocketAddr>; 2]) -> Self {
        let fit = |name: &str, t: Transport| {
            let t = t.only_udp();
            match stun[usize::from(name == "carol")] {
                Some(at) => t.stun(at.to_string()).unwrap(),
                None => t,
            }
        };
        Self::made([false; 2], false, 0, false, KNOCKS, fit).await
    }

    /// Both can be reached, over UDP as well if `udp`.
    pub async fn with_udp(udp: bool) -> Self {
        Self::made([true; 2], false, 0, udp, 0, |_, t| t).await
    }

    async fn made(
        open: [bool; 2],
        resume: bool,
        ms: u64,
        udp: bool,
        knocks: u64,
        fit: impl Fn(&str, Transport) -> Transport,
    ) -> Self {
        let a = node(true).await;
        let id = found(&a, resume);
        let mut people = Vec::new();
        for (name, open) in [("bob", open[0]), ("carol", open[1])] {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut here = tcp.local_addr().unwrap().to_string();
            if ms > 0 {
                here = delayed(here, ms / 2).await;
            }
            let (road, at, udp) = loop {
                let road = Road::to(here.clone()).await;
                let at = if open { road.addr.clone() } else { dead_end().await };
                if !udp {
                    break (road, at, None);
                }
                // Next to the road, which is where the other end looks for it.
                // Somebody may have that port already.
                if let Ok(udp) = tokio::net::UdpSocket::bind(&at).await {
                    break (road, at, Some(udp));
                }
            };
            let mut node = Node::new(Arc::new(fit(name, Transport::tcp(at))));
            node.allow_tunnels();
            if name == "carol" {
                node.features = node.features & !KNOCKS | knocks;
            }
            let p = Arc::new(Mutex::new(Prog { node, seen: Vec::new() }));
            crate::node::start(&p, Some(tcp), udp);
            let code = lock(&a).node.make_invite(&id, None, None).unwrap();
            let me = Arc::new(Identity::generate(name));
            crate::join::join(&p, me, Invite::decode(&code).unwrap(), None, || ()).await.unwrap();
            lock(&p).node.allow_direct(&id, true);
            people.push((p, road));
        }
        let (c, to_c) = people.pop().unwrap();
        let (b, to_b) = people.pop().unwrap();
        knows(&b, &id, "carol").await;
        let (seen, dgrams) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
        let (s, d, bob, carol) = (seen.clone(), dgrams.clone(), me(&b, &id), me(&c, &id));
        lock(&a).node.network_mut(&id).unwrap().tunnels.meddle =
            Some(Box::new(move |_, who, m| {
                if let WireMsg::TunnelData { data, .. } = &m {
                    s.fetch_add(data.len() as u32, Ordering::SeqCst);
                }
                if let WireMsg::TunnelDgram { .. } = &m {
                    d.fetch_add(1, Ordering::SeqCst);
                }
                vec![(who, if who == bob { carol } else { bob }, m)]
            }));
        Self { a, b, c, id, roads: [to_b, to_c], seen, dgrams }
    }

    pub fn dgrams(&self) -> u32 {
        self.dgrams.load(Ordering::SeqCst)
    }

    pub fn cut(&self) {
        self.roads.iter().for_each(|r| r.cut());
    }

    pub fn direct(&self) -> bool {
        let one = |p: &Program, o: &Program| {
            let who = me(o, &self.id);
            lock(p).node.network(&self.id).is_some_and(|n| n.is_direct(&who))
        };
        one(&self.b, &self.c) && one(&self.c, &self.b)
    }

    /// Is bob still looking for a direct way to carol?
    fn trying(&self) -> bool {
        let (p, who) = (lock(&self.b), me(&self.c, &self.id));
        let net = p.node.network(&self.id).unwrap();
        let trying = net.ends_with(&who).any(|e| net.direct_pending(&e.mux));
        trying
    }

    fn taken(&self) -> [u32; 2] {
        [self.roads[0].taken(), self.roads[1].taken()]
    }

    pub async fn to_carol(&self, port: u16) -> Result<Stream, Gone> {
        connect(&self.b, &self.id, &me(&self.c, &self.id), port).await
    }

    /// Bob sends something to carol and back. Returns how much of it the host
    /// carried.
    async fn talk(&self, port: u16) -> u32 {
        let data = noise(300_000);
        let s = self.to_carol(port).await.unwrap();
        let before = self.seen.load(Ordering::SeqCst);
        assert!(there_and_back(s, &data).await.unwrap() == data);
        self.seen.load(Ordering::SeqCst) - before
    }

    fn end(&self, at: &Program) {
        let mut p = lock(at);
        p.node.end(&self.id, "done", true);
        pump(&mut *p);
    }

    /// A stream from bob to carol on a direct link.
    async fn pair(&self, port: u16) -> (Stream, Stream) {
        let mut l = listen(&self.c, &self.id, port);
        let (s, t) = tokio::join!(self.to_carol(port), l.accept());
        assert!(self.direct());
        (s.unwrap(), t.unwrap())
    }
}

/// It fails, and soon. Not just the end of the data, either.
async fn broken(s: &mut Stream) {
    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf)).await;
    assert!(read.expect("still open").is_err());
}

#[tokio::test]
async fn members_who_both_want_it_skip_the_host() {
    let t = Town::new([true, true], false).await;
    echo(listen(&t.c, &t.id, 5));
    // Already the very first stream.
    assert_eq!(t.talk(5).await, 0, "the host carried some of it");
    assert!(t.direct());
    assert_eq!(t.taken(), [0, 1], "one connection, to the one who was asked");
    // The other way it's the same link.
    echo(listen(&t.b, &t.id, 6));
    let s = connect(&t.c, &t.id, &me(&t.b, &t.id), 6).await.unwrap();
    assert_eq!(there_and_back(s, b"hi").await.unwrap(), b"hi");
    assert_eq!(t.taken(), [0, 1]);
    // Their lists were compared here as well.
    let bob = me(&t.b, &t.id);
    let names = lock(&t.b).node.network(&t.id).unwrap().confirmed_by(&bob);
    assert_eq!(names, ["carol"]);
}

#[tokio::test]
async fn one_who_does_not_want_it_is_never_connected_to_or_told_on() {
    for off in 0..2 {
        let t = Town::new([true, true], false).await;
        let (no, yes) = if off == 0 { (&t.b, &t.c) } else { (&t.c, &t.b) };
        lock(no).node.allow_direct(&t.id, false);
        echo(listen(&t.c, &t.id, 5));
        let started = Instant::now();
        assert!(t.talk(5).await > 600_000, "through the host");
        assert!(started.elapsed() < direct::WAIT, "waited for nothing");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!t.direct());
        assert_eq!(t.taken(), [0, 0]);
        for p in [yes, no] {
            assert!(lock(p).node.tickets.is_empty(), "an address was given away");
        }
    }
}

#[tokio::test]
async fn whoever_can_be_reached_is() {
    let t = Town::new([true, false], false).await;
    echo(listen(&t.c, &t.id, 5));
    t.talk(5).await;
    until(|| t.direct()).await;
    assert_eq!(t.taken(), [1, 0], "carol called bob, since bob couldn't reach carol");
    assert_eq!(t.talk(5).await, 0);
}

#[tokio::test]
async fn if_nobody_can_be_reached_there_is_still_the_host() {
    let t = Town::new([false, false], false).await;
    echo(listen(&t.c, &t.id, 5));
    // The stream goes ahead once they've given up. If it had only run out of
    // patience, they'd still be at it.
    t.to_carol(5).await.unwrap();
    assert!(!t.trying());
    assert!(t.talk(5).await > 600_000);
    assert!(!t.direct());
}

#[tokio::test]
async fn two_whom_nobody_can_reach_meet_halfway() {
    for _ in 0..5 {
        let t = Town::shut(false).await;
        echo(listen(&t.c, &t.id, 5));
        assert_eq!(t.talk(5).await, 0, "not even the first stream took the host");
        assert!(t.direct());
        assert_eq!(t.taken(), [0, 0]);
    }
}

#[tokio::test]
async fn and_over_udp_if_nothing_else_works() {
    for _ in 0..5 {
        let t = Town::only_udp([None; 2]).await;
        echo(listen(&t.c, &t.id, 5));
        assert_eq!(t.talk(5).await, 0, "not even the first stream took the host");
        assert!(t.direct());
        // It ends like any other.
        let (mut s, _r) = t.pair(6).await;
        lock(&t.c).node.allow_direct(&t.id, false);
        broken(&mut s).await;
    }
}

/// Datagrams that came in beside the stream.
fn beside(p: &Program, id: &RoomId, who: &[u8; 32]) -> u32 {
    let mut p = lock(p);
    let net = p.node.network_mut(id).unwrap();
    net.ends_with(who).map(|e| e.mux.beside.load(Ordering::SeqCst)).sum()
}

#[tokio::test]
async fn over_udp_datagrams_do_not_wait_for_the_stream() {
    // The least that QUIC needs.
    let t = Town::only_udp([Some(far_off(0, 0, 1200).await); 2]).await;
    let l = super::dgram::take(&t.c, &t.id, 5);
    t.to_carol(5).await.err().unwrap();
    until(|| t.direct()).await;
    for i in 0..20 {
        super::dgram::send(&t.b, &t.id, &t.c, 5, &[i]).await.unwrap();
        assert_eq!(super::dgram::soon(&l).await.unwrap().bytes, [i]);
    }
    // The largest there is doesn't fit, which is no reason to lose it.
    let large = vec![7; super::super::dgram::MAX_DATAGRAM];
    super::dgram::send(&t.b, &t.id, &t.c, 5, &large).await.unwrap();
    assert_eq!(super::dgram::soon(&l).await.unwrap().bytes, large);
    assert_eq!(t.dgrams(), 0, "the host saw some");
    assert!(beside(&t.c, &t.id, &me(&t.b, &t.id)) >= 20);
}

#[tokio::test]
async fn a_server_can_say_where_we_are_seen() {
    let stun = crate::transport::stun::tests::server;
    let (honest, wrong) = (stun(0, 0).await, stun(1, 0).await);
    // One wrong port is fine: the other end sees where the knocks come from.
    for who in [[honest; 2], [honest, wrong], [wrong, honest]] {
        let t = Town::only_udp(who.map(Some)).await;
        echo(listen(&t.c, &t.id, 5));
        t.talk(5).await;
        until(|| t.direct()).await;
    }
    // One that says nothing holds nobody up for long.
    let t = Town::only_udp([Some(honest), Some(stun(0, 99).await)]).await;
    echo(listen(&t.c, &t.id, 5));
    let started = Instant::now();
    assert!(t.talk(5).await > 600_000, "through the host");
    // Each of the two gets a turn.
    assert!(started.elapsed() < 2 * (direct::REACH + Duration::from_secs(2)));
    assert!(!t.direct());
}

#[tokio::test]
async fn two_who_knock_never_miss_each_other() {
    async fn hi(mut s: TcpStream) -> Option<()> {
        s.write_all(b"hi").await.ok()?;
        s.read_exact(&mut [0; 2]).await.ok().map(drop)
    }
    let tcp = Transport::tcp("127.0.0.1:1".into());
    let all = (0..50).map(|i| {
        let [a, b] = [0, 1].map(|_| tcp.spots(None, false).remove(0));
        let (at_a, at_b) = (a.seen, b.seen);
        tokio::spawn(async move {
            // One is later than the other, by up to half a second.
            let late = async {
                tokio::time::sleep(Duration::from_millis(i * 10)).await;
                b.meet(at_a, hi).await
            };
            tokio::join!(a.meet(at_b, hi), late)
        })
    });
    for t in all.collect::<Vec<_>>() {
        let met = tokio::time::timeout(direct::REACH, t).await.expect("missed");
        assert_eq!(met.unwrap(), (Some(()), Some(())));
    }
}

#[tokio::test]
async fn knocking_takes_the_ticket_too() {
    let t = Town::new([true, true], false).await;
    let bob = lock(&t.b).node.transport.clone();
    let only = |udp: bool| {
        let t = Transport::tcp("127.0.0.1:1".into());
        if udp {
            t.only_udp()
        } else {
            t.no_udp()
        }
    };
    for (right, quic) in [(false, false), (true, false), (false, true), (true, true)] {
        let (theirs, mut ours) = (
            direct::Places::find(&only(quic), None, false).await,
            direct::Places::find(&only(quic), None, false).await,
        );
        let (from_c, from_b) = (theirs.knock(false, None), ours.knock(true, Some(9)));
        let ticket = ticket(&t);
        tokio::spawn(direct::knock_back(t.c.clone(), t.id, theirs, ticket, from_b));
        let mut conn = if quic {
            let (mut holes, pass) = ours.holes.take().unwrap();
            let q = from_c.quic.unwrap();
            let s = holes.remove(0).meet(&pass, &q.card, q.at[0], true, |_| true).await.unwrap();
            bob.greet(Box::new(s)).await.unwrap()
        } else {
            let shake = |s| async { bob.greet(Box::new(s)).await.ok() };
            ours.spots.remove(0).meet(from_c.at[0], shake).await.unwrap()
        };
        let ticket = if right { ticket } else { [7; 16] };
        conn.writer.send(&WireMsg::DirectHello { ticket }).await.unwrap();
        // With the right one, carol waits for the tunnel. Else it's over.
        let end = tokio::time::timeout(Duration::from_millis(500), conn.reader.recv()).await;
        assert_eq!(end.is_err(), right);
        assert_eq!(lock(&t.c).node.tickets.len(), usize::from(!right), "used up only by itself");
        lock(&t.c).node.tickets.clear();
    }
}

#[tokio::test]
async fn nobody_makes_us_knock_just_anywhere() {
    let t = Town::shut(false).await;
    lock(&t.b).node.allow_direct(&t.id, false);
    let mux = bobs_mux(&t).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let printer = l.local_addr().unwrap();
    let knocked = || tokio::time::timeout(Duration::from_millis(300), l.accept());
    let knock =
        |answer| Frame::Knock(Knock { answer, at: vec![printer; 50], udp: None, quic: None });
    // Not asked for, and carol never said where she'd be.
    for answer in [false, true, true] {
        mux.say(knock(answer));
    }
    assert!(knocked().await.is_err());
    // She did now: once, and one address of each kind.
    mux.say(Frame::Direct(Direct::Willing));
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        mux.say(knock(true));
    }
    // Nobody here wants anything from her, and she gives up soon.
    let from = knocked().await.unwrap().unwrap().1;
    for _ in 0..4 {
        assert_eq!(knocked().await.unwrap().unwrap().1, from, "another try");
    }
    assert!(knocked().await.is_err(), "more than once");
}

#[tokio::test]
async fn nor_over_udp() {
    let t = Town::only_udp([None; 2]).await;
    lock(&t.b).node.allow_direct(&t.id, false);
    let mux = bobs_mux(&t).await;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let printer = sock.local_addr().unwrap();
    let card = crate::transport::Pass::new().unwrap().card();
    let quic = direct::Quic { at: vec![printer; 50], card };
    let knock = |answer| {
        Frame::Knock(Knock { answer, at: Vec::new(), udp: None, quic: Some(quic.clone()) })
    };
    let knocked = || async {
        let mut buf = [0; 2000];
        let got = tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf)).await;
        got.ok().map(|r| r.unwrap())
    };
    for answer in [false, true, true] {
        mux.say(knock(answer));
    }
    assert_eq!(knocked().await, None);
    mux.say(Frame::Direct(Direct::Willing));
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        mux.say(knock(true));
    }
    // From one place, in small bits, not often, and not for long.
    let started = Instant::now();
    let (n, from) = knocked().await.unwrap();
    assert_eq!(n, 16);
    let mut all = 1;
    while let Some(next) = knocked().await {
        assert_eq!(next, (16, from));
        all += 1;
        assert!(started.elapsed() < direct::REACH + Duration::from_secs(1));
    }
    assert!((5..=direct::REACH.as_millis() / 100 + 2).contains(&all), "{all}");
}

#[test]
fn knocks_only_go_where_everyone_could_go() {
    let tcp = Transport::tcp("192.168.1.5:4790".into());
    for (at, good) in [
        ("93.184.216.34:80", true),
        ("[2a00:1::1]:80", true),
        ("192.168.1.1:80", false),
        ("100.72.1.1:80", false),
        ("127.0.0.1:80", false),
        ("[::ffff:10.0.0.1]:80", false),
        ("[fd00::1]:80", false),
        ("93.184.216.34:0", false),
    ] {
        assert_eq!(direct::may_knock(&tcp, &at.parse().unwrap(), false), good, "{at}");
    }
    let tor = Transport::tor();
    assert!(tor.spots(Some([93, 184, 216, 34].into()), false).is_empty());
    assert!(!direct::may_knock(&tor, &"93.184.216.34:80".parse().unwrap(), false));
}

/// The way to someone in a network over Tor. Here that's only a word: tests
/// have no Tor, and whatever isn't a knock stands in for an onion service.
struct OverTor {
    a: Program,
    b: Program,
    id: RoomId,
}

impl OverTor {
    /// alice hosts, bob is in. Who may show their address?
    async fn new(alice: bool, bob: bool) -> Self {
        let (a, b) = (node(true).await, node(true).await);
        let id = found(&a, false);
        super::dgram::join(&a, &id, "bob", &b).await;
        for (p, show) in [(&a, alice), (&b, bob)] {
            over_tor(p, &id);
            lock(p).node.show_ip(&id, show);
        }
        Self { a, b, id }
    }

    /// Bob's first stream, which is too early for anything but Tor.
    async fn first(&self) {
        echo(listen(&self.a, &self.id, 5));
        assert_eq!(there_and_back(self.stream(5).await, b"hi").await.unwrap(), b"hi");
    }

    async fn stream(&self, port: u16) -> Stream {
        connect(&self.b, &self.id, &me(&self.a, &self.id), port).await.unwrap()
    }

    fn shown(&self) -> [bool; 2] {
        [(&self.a, &self.b), (&self.b, &self.a)].map(|(p, o)| {
            let who = me(o, &self.id);
            lock(p).node.network(&self.id).is_some_and(|n| n.is_shown(&who) && n.is_direct(&who))
        })
    }
}

fn over_tor(p: &Program, id: &RoomId) {
    let mut p = lock(p);
    let net = p.node.network_mut(id).unwrap();
    net.over_tor = true;
    net.tunnels.direct = true;
}

async fn before_long(what: impl Fn() -> bool) -> bool {
    for _ in 0..100 {
        if what() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn over_tor_the_host_can_be_met_by_knocking() {
    let t = OverTor::new(true, true).await;
    t.first().await;
    assert!(before_long(|| t.shown() == [true; 2]).await);
    // New streams take it, from either end.
    let on = |p: &Program, o: &Program| {
        let mut p = lock(p);
        let net = p.node.network_mut(&t.id).unwrap();
        let who = me(o, &t.id);
        net.ends_with(&who).filter(|e| e.shown()).map(|e| e.mux.streams()).sum::<usize>()
    };
    let before = on(&t.b, &t.a);
    let s = t.stream(5).await;
    assert_eq!(on(&t.b, &t.a), before + 1);
    assert_eq!(there_and_back(s, b"hi").await.unwrap(), b"hi");
    let mut l = listen(&t.b, &t.id, 6);
    let bob = me(&t.b, &t.id);
    let (s, r) = tokio::join!(connect(&t.a, &t.id, &bob, 6), l.accept());
    let (mut s, _r) = (s.unwrap(), r.unwrap());
    assert_eq!(on(&t.a, &t.b), 1);
    // Whoever takes it back cuts it, and Tor is still there.
    lock(&t.b).node.show_ip(&t.id, false);
    broken(&mut s).await;
    assert!(before_long(|| t.shown() == [false; 2]).await);
    assert_eq!(there_and_back(t.stream(5).await, b"hi").await.unwrap(), b"hi");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(t.shown(), [false; 2]);
    // And if they change their mind once more, it's soon back.
    lock(&t.b).node.show_ip(&t.id, true);
    t.stream(5).await;
    assert!(before_long(|| t.shown() == [true; 2]).await);
}

#[tokio::test]
async fn over_tor_nobody_knocks_unless_both_allow_it() {
    for (alice, bob) in [(true, false), (false, true), (false, false)] {
        let t = OverTor::new(alice, bob).await;
        t.first().await;
        for (p, o) in [(&t.a, &t.b), (&t.b, &t.a)] {
            let who = me(o, &t.id);
            let mut p = lock(p);
            let net = p.node.network_mut(&t.id).unwrap();
            let muxes: Vec<_> = net.ends_with(&who).map(|e| e.mux.clone()).collect();
            assert!(!muxes.is_empty() && muxes.iter().all(|m| !direct::knocks(m)));
        }
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(t.shown(), [false; 2], "{alice} {bob}");
        assert!(lock(&t.a).node.tickets.is_empty() && lock(&t.b).node.tickets.is_empty());
    }
}

#[tokio::test]
async fn members_over_tor_knock_first_and_have_onions_to_fall_back_on() {
    // Both could be reached "over Tor".
    let t = Town::made([true; 2], false, 0, false, KNOCKS, |_, t| t).await;
    [&t.a, &t.b, &t.c].into_iter().for_each(|p| over_tor(p, &t.id));
    lock(&t.b).node.show_ip(&t.id, true);
    lock(&t.c).node.show_ip(&t.id, true);
    echo(listen(&t.c, &t.id, 5));
    t.to_carol(5).await.unwrap();
    assert!(before_long(|| t.direct()).await);
    assert_eq!(t.taken(), [0, 0]);
    let shown =
        |p: &Program, o: &Program| lock(p).node.network(&t.id).unwrap().is_shown(&me(o, &t.id));
    assert!(shown(&t.b, &t.c) && shown(&t.c, &t.b));

    // Carol doesn't want to be seen: then it's an onion service.
    lock(&t.c).node.show_ip(&t.id, false);
    assert!(before_long(|| !shown(&t.b, &t.c) && !shown(&t.c, &t.b)).await);
    t.to_carol(5).await.unwrap();
    assert!(before_long(|| t.direct()).await);
    assert!(!shown(&t.b, &t.c) && !shown(&t.c, &t.b));
    assert_eq!(t.taken(), [0, 1]);
}

#[tokio::test]
async fn nor_does_a_slow_server_make_it_too_late_to_change_ones_mind() {
    let stun = crate::transport::stun::tests::server;
    for who in 0..2 {
        // Has an answer for one of them only after 0.8 s.
        let mut all = [stun(0, 0).await; 2];
        all[who] = stun(0, 2).await;
        let t = Town::only_udp(all.map(Some)).await;
        [&t.a, &t.b, &t.c].into_iter().for_each(|p| over_tor(p, &t.id));
        for p in [&t.b, &t.c] {
            lock(p).node.show_ip(&t.id, true);
        }
        echo(listen(&t.c, &t.id, 5));
        let muxes = |p: &Program, o: &Program| -> Vec<_> {
            let who = me(o, &t.id);
            let mut p = lock(p);
            let net = p.node.network_mut(&t.id).unwrap();
            net.ends_with(&who).map(|e| e.mux.clone()).collect()
        };
        let (slow, other) = if who == 0 { (&t.b, &t.c) } else { (&t.c, &t.b) };
        t.to_carol(5).await.unwrap();
        // They're at it.
        let busy = |p: &Program, o: &Program| {
            let who = me(o, &t.id);
            lock(p).node.network(&t.id).unwrap().tunnels.talks.get(&who).is_some_and(|t| t.at_it())
        };
        until(|| busy(slow, other)).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let theirs = muxes(other, slow);
        assert!(!theirs.is_empty());
        lock(slow).node.show_ip(&t.id, false);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let told = theirs.iter().map(|m| m.told.load(Ordering::SeqCst)).sum::<u32>();
        assert_eq!(told, 0, "{who}: an address was given away");
    }
}

#[tokio::test]
async fn a_change_of_mind_counts_at_once() {
    // A tunnel from before it was allowed doesn't stand in the way.
    let t = OverTor::new(true, false).await;
    t.first().await;
    lock(&t.b).node.show_ip(&t.id, true);
    assert_eq!(there_and_back(t.stream(5).await, b"hi").await.unwrap(), b"hi");
    assert!(before_long(|| t.shown() == [true; 2]).await);

    // And a knock under way when it's taken back comes to nothing.
    let t = Town::made([true; 2], false, 0, false, KNOCKS, |_, t| t).await;
    let carol = me(&t.c, &t.id);
    let takes = |knocked| lock(&t.b).node.network(&t.id).unwrap().takes_direct(&carol, knocked);
    assert!(takes(true));
    over_tor(&t.b, &t.id);
    assert!(!takes(true) && takes(false));
    lock(&t.b).node.show_ip(&t.id, true);
    assert!(takes(true));
    lock(&t.b).node.show_ip(&t.id, false);
    assert!(!takes(true) && takes(false));
}

#[tokio::test]
async fn without_tor_the_way_to_the_host_is_the_direct_one() {
    let (a, b) = (node(true).await, node(true).await);
    let id = found(&a, false);
    super::dgram::join(&a, &id, "bob", &b).await;
    [&a, &b].into_iter().for_each(|p| lock(p).node.allow_direct(&id, true));
    lock(&b).node.show_ip(&id, true);
    echo(listen(&a, &id, 5));
    let s = connect(&b, &id, &me(&a, &id), 5).await.unwrap();
    assert_eq!(there_and_back(s, b"hi").await.unwrap(), b"hi");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    for (p, o) in [(&a, &b), (&b, &a)] {
        let who = me(o, &id);
        let p = lock(p);
        let net = p.node.network(&id).unwrap();
        assert!(net.is_direct(&who) && !net.ip_shown());
        assert!(net.ends_with(&who).count() == 1 && !net.ends_with(&who).any(|e| e.direct()));
    }
}

/// The host's door is for joining. A ticket for the knock is no good there.
#[tokio::test]
async fn a_ticket_from_the_host_is_no_good_at_its_door() {
    let t = OverTor::new(true, true).await;
    let ticket = [7; 16];
    let bob = me(&t.b, &t.id);
    let until = std::time::Instant::now() + Duration::from_secs(60);
    lock(&t.a).node.tickets.insert(ticket, direct::Ticket::new(t.id, bob, until));
    let (at, transport) = {
        let p = lock(&t.a);
        (p.node.transport.advertised(), p.node.transport.clone())
    };
    let mut conn = transport.dial(&at, None).await.unwrap();
    conn.writer.send(&WireMsg::DirectHello { ticket }).await.unwrap();
    assert!(denied(&mut conn).await);
}

#[tokio::test]
async fn with_tor_knocking_takes_permission_and_a_public_address() {
    let tor = Transport::tor();
    assert!(tor.spots(None, false).is_empty());
    let known = Some([93, 184, 216, 34].into());
    assert!(tor.holes(known, false).await.is_empty());
    assert!(!tor.holes(known, true).await.is_empty());
    assert!(Transport::tor().no_udp().holes(known, true).await.is_empty());
    let seen: Vec<_> = tor.spots(None, true).iter().map(|s| s.seen.ip()).collect();
    assert!(seen.iter().all(|ip| ip.is_ipv6() && crate::router::is_public(*ip)), "{seen:?}");
    let knock = |a: &str| direct::may_knock(&tor, &a.parse().unwrap(), true);
    assert!(knock("[2a00:1450:4001:801::200e]:443"));
    for a in ["127.0.0.1:80", "[::1]:80", "192.168.1.1:80", "[fe80::1]:80", "[fd00::1]:80"] {
        assert!(!knock(a), "{a}");
    }
    // What's named as an address is still only an onion service.
    assert!(!direct::may_dial(&tor, "[2a00:1450:4001:801::200e]:443"));
}

#[tokio::test]
async fn only_the_host_says_where_we_are_seen() {
    let t = Town::new([true, true], false).await;
    let carol = me(&t.c, &t.id);
    let mut p = lock(&t.b);
    let mut hear = |from, ip: [u8; 4]| {
        p.node.on_wire(t.id, from, WireMsg::SeenAt { ip: ip.into() });
        p.node.network(&t.id).unwrap().tunnels.seen_at.map(|ip| ip.octets())
    };
    assert_eq!(hear(PeerKind::Member(carol), [93, 184, 216, 34]), None);
    assert_eq!(hear(PeerKind::Host, [192, 168, 1, 5]), None);
    assert_eq!(hear(PeerKind::Host, [93, 184, 216, 34]), Some([93, 184, 216, 34]));
}

#[tokio::test]
async fn asking_each_other_at_once_makes_one_link() {
    for _ in 0..5 {
        let t = Town::new([true, true], false).await;
        echo(listen(&t.c, &t.id, 5));
        echo(listen(&t.b, &t.id, 6));
        let (bob, carol) = (me(&t.b, &t.id), me(&t.c, &t.id));
        let (x, y) = tokio::join!(connect(&t.b, &t.id, &carol, 5), connect(&t.c, &t.id, &bob, 6));
        for s in [x.unwrap(), y.unwrap()] {
            assert_eq!(there_and_back(s, b"hi").await.unwrap(), b"hi");
        }
        until(|| t.direct()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(t.taken().iter().sum::<u32>(), 1, "{:?}", t.taken());
    }
}

#[tokio::test]
async fn a_cut_direct_link_is_an_error_and_then_replaced() {
    let t = Town::new([true, true], false).await;
    let (mut s, _t) = t.pair(5).await;
    echo(listen(&t.c, &t.id, 6));
    t.roads[1].cut();
    broken(&mut s).await;
    until(|| !t.direct()).await;
    // At once through the host, and soon directly again.
    t.talk(6).await;
    until(|| t.direct()).await;
    assert_eq!(t.talk(6).await, 0);
}

#[tokio::test]
async fn direct_links_end_with_the_network_the_membership_and_the_permission() {
    let t = Town::new([true, true], false).await;
    let (mut s, mut r) = t.pair(5).await;
    t.end(&t.a);
    for s in [&mut s, &mut r] {
        broken(s).await;
    }

    let t = Town::new([true, true], false).await;
    let (mut s, mut r) = t.pair(5).await;
    {
        let mut p = lock(&t.a);
        p.node.kick(&t.id, "carol", false).unwrap();
        pump(&mut *p);
    }
    for s in [&mut s, &mut r] {
        broken(s).await;
    }
    assert!(!lock(&t.b).node.network(&t.id).unwrap().tunnels.ends.values().any(|e| e.direct()));

    let t = Town::new([true, true], false).await;
    let (mut s, mut r) = t.pair(5).await;
    lock(&t.c).node.allow_direct(&t.id, false);
    for s in [&mut s, &mut r] {
        broken(s).await;
    }
    echo(listen(&t.c, &t.id, 6));
    assert!(t.talk(6).await > 600_000);
    assert!(!t.direct());
}

#[tokio::test]
async fn a_removed_member_who_does_not_hang_up_is_cut_off() {
    let t = Town::new([true, true], true).await;
    let (mut s, _r) = t.pair(5).await;
    {
        // Carol hears nothing of it.
        let mut p = lock(&t.a);
        let carol = me(&t.c, &t.id);
        let Role::Host { peers } = &p.node.network(&t.id).unwrap().role else { panic!() };
        let conn = peers[&carol].conn;
        p.node.connection_lost(t.id, PeerKind::Member(carol), conn);
        p.node.kick(&t.id, "carol", true).unwrap();
        pump(&mut *p);
    }
    broken(&mut s).await;
    assert!(lock(&t.c).node.network(&t.id).is_some(), "carol is still trying to come back");
    assert_eq!(t.to_carol(5).await.err(), Some(Gone::Unreachable));
}

#[tokio::test]
async fn a_direct_link_outlives_a_short_break_of_the_other_one() {
    let t = Town::new([true, true], true).await;
    let (mut s, mut r) = t.pair(5).await;
    {
        let mut p = lock(&t.b);
        let Role::Member { host } = &p.node.network(&t.id).unwrap().role else { panic!() };
        let conn = host.conn;
        p.node.connection_lost(t.id, PeerKind::Host, conn);
        pump(&mut *p);
    }
    s.write_all(b"x").await.unwrap();
    assert_eq!(r.read_u8().await.unwrap(), b'x');
    until(|| lock(&t.b).seen.contains(&"reconnected".to_string())).await;
    r.write_all(b"y").await.unwrap();
    assert_eq!(s.read_u8().await.unwrap(), b'y');
    // But not the network.
    t.end(&t.b);
    broken(&mut r).await;
}

/// Like the one next door, on a direct link:
/// `cargo test --release -p cxn --lib speed -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn speed() {
    for ms in [0, 20, 50, 150] {
        let t = Town::far([true, true], false, ms).await;
        echo(listen(&t.c, &t.id, 9));
        let _ = t.to_carol(9).await.unwrap();
        until(|| t.direct()).await;
        println!("direct {ms:3} ms away: {}", measure(&t.b, &t.c, &t.id).await);
    }
}

/// A STUN server that puts everyone who asks `ms` away from the others, on a
/// line that loses one packet in `lost`, and every one of more than `mtu` bytes.
async fn far_off(ms: u64, lost: u64, mtu: usize) -> SocketAddr {
    use tokio::net::UdpSocket;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 100];
        while let Ok((n, who)) = s.recv_from(&mut buf).await {
            let gate = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let SocketAddr::V4(seen) = gate.local_addr().unwrap() else { panic!() };
            let _ =
                s.send_to(&crate::transport::stun::tests::answer(&buf[8..n], seen, 1), who).await;
            let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>, SocketAddr)>();
            let out = gate.clone();
            tokio::spawn(async move {
                while let Some((when, what, to)) = rx.recv().await {
                    tokio::time::sleep_until(when.into()).await;
                    let _ = out.send_to(&what, to).await;
                }
            });
            tokio::spawn(async move {
                let (mut buf, mut other, mut i) = ([0; 2000], who, 0u64);
                while let Ok((n, from)) = gate.recv_from(&mut buf).await {
                    let to = if from == who { other } else { who };
                    if from != who {
                        other = from;
                    }
                    i += 1;
                    if n > mtu {
                        continue;
                    }
                    if lost == 0 || i.wrapping_mul(0x9E37_79B9_7F4A_7C15) % lost != 0 {
                        let when = Instant::now() + Duration::from_millis(ms);
                        let _ = tx.send((when, buf[..n].to_vec(), to));
                    }
                }
            });
        }
    });
    at
}

/// `speed_over_udp`, started like `speed`.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn speed_over_udp() {
    for (ms, lost) in [(0, 0), (20, 0), (50, 0), (150, 0), (50, 100)] {
        // What bob sends goes through carol's gate, and hers through his.
        let stun = far_off(ms / 2, lost, 1500).await;
        let t = Town::only_udp([Some(stun); 2]).await;
        echo(listen(&t.c, &t.id, 9));
        let _ = t.to_carol(9).await.unwrap();
        until(|| t.direct()).await;
        let what = measure(&t.b, &t.c, &t.id).await;
        println!("over UDP {ms:3} ms away, {lost:3}: {what}");
    }
}

// A hostile member.

/// Someone at carol's door with a ticket that's good, or not.
async fn at_the_door(t: &Town, ticket: [u8; 16]) -> Conn {
    let addr = lock(&t.c).node.transport.advertised();
    let mut conn = Transport::tcp(String::new()).dial(&addr, None).await.unwrap();
    conn.writer.send(&WireMsg::DirectHello { ticket }).await.unwrap();
    conn
}

use crate::transport::Conn;

/// One that carol gave to bob.
fn ticket(t: &Town) -> [u8; 16] {
    let ticket = noise(16).try_into().unwrap();
    let bob = me(&t.b, &t.id);
    let until = Instant::now() + Duration::from_secs(5);
    lock(&t.c).node.tickets.insert(ticket, direct::Ticket::new(t.id, bob, until));
    ticket
}

async fn denied(conn: &mut Conn) -> bool {
    matches!(conn.reader.recv().await, Ok(WireMsg::JoinDenied { reason }) if reason.contains("invite"))
}

#[tokio::test]
async fn a_ticket_is_good_once_and_only_for_whom_it_was_made() {
    let t = Town::new([true, true], false).await;
    assert!(denied(&mut at_the_door(&t, [7; 16]).await).await, "made up");

    // Mallory got hold of bob's, but can't sign for bob.
    let stolen = ticket(&t);
    let mut conn = at_the_door(&t, stolen).await;
    let (bob, carol) = (me(&t.b, &t.id), me(&t.c, &t.id));
    let mallory = Identity::generate("mallory");
    let mut hs = Handshake::new(true, &prologue(&t.id, &bob, &carol)).unwrap();
    let tunnel = [3; 16];
    let (room_id, peer) = ([0; 16], [0; 32]);
    let data = hs.write().unwrap();
    conn.writer.send(&WireMsg::TunnelOpen { room_id, tunnel, peer, data }).await.unwrap();
    let Ok(WireMsg::TunnelData { data, .. }) = conn.reader.recv().await else { panic!() };
    hs.read(&data).unwrap();
    while !hs.finished() {
        let data = hs.write().unwrap();
        conn.writer.send(&WireMsg::TunnelData { room_id, tunnel, peer, data }).await.unwrap();
    }
    let mut session = hs.finish(&LABELS).unwrap();
    let greeting = lock(&t.b).node.network(&t.id).unwrap().greeting();
    let sig = mallory.sign(&channel_binding(&session.hash, "cxn-opener"));
    let data =
        session.sealer.seal(&postcard::to_allocvec(&Hello { sig, greeting, features: 0 }).unwrap());
    let data = data.unwrap();
    conn.writer.send(&WireMsg::TunnelData { room_id, tunnel, peer, data }).await.unwrap();
    let closed = async {
        loop {
            match conn.reader.recv().await {
                Ok(WireMsg::TunnelClose { reason, .. }) => break reason,
                Ok(WireMsg::TunnelData { .. }) => {}
                other => panic!("{other:?}"),
            }
        }
    };
    assert_eq!(closed.await, Gone::Broken.code());
    assert!(!t.direct());

    // It's used up.
    assert!(denied(&mut at_the_door(&t, stolen).await).await);
    // One for someone who has left since is worth nothing.
    let late = ticket(&t);
    t.end(&t.b);
    until(|| lock(&t.c).seen.contains(&"-bob".to_string())).await;
    assert!(denied(&mut at_the_door(&t, late).await).await);
}

#[tokio::test]
async fn an_address_that_leads_to_one_network_takes_tickets_for_that_one_only() {
    let t = Town::new([true, true], false).await;
    let (x, y) = (ticket(&t), ticket(&t));
    let mut p = lock(&t.c);
    assert!(p.node.take_ticket(&x, Some([9; 16])).is_none());
    assert!(p.node.take_ticket(&x, None).is_none(), "used up all the same");
    assert!(p.node.take_ticket(&y, Some(t.id)).is_some());
    let bob = p.node.network(&t.id).unwrap().members()[1].id.sign_pk;
    let z = [1; 16];
    p.node.tickets.insert(z, direct::Ticket::new(t.id, bob, Instant::now()));
    assert!(p.node.take_ticket(&z, None).is_none(), "too old");
}

#[test]
fn a_member_can_not_send_us_just_anywhere() {
    let tcp = Transport::tcp("203.0.113.5:4790".into());
    for good in ["198.51.100.7:80", "192.168.1.4:4790", "[2001:db8::1]:4790"] {
        assert!(direct::may_dial(&tcp, good), "{good}");
    }
    for bad in [
        "127.0.0.1:80",
        "[::1]:80",
        "[::ffff:127.0.0.1]:80",
        "0.0.0.0:80",
        "[::]:80",
        "169.254.169.254:80",
        "[fe80::1]:80",
        "255.255.255.255:80",
        "224.0.0.1:80",
        "198.51.100.7:0",
        "localhost:80",
        "tracker.example:80",
        "",
    ] {
        assert!(!direct::may_dial(&tcp, bad), "{bad}");
    }
    // Offline when it started, so it had no better address to advertise.
    let any = "[::]:4790".parse().unwrap();
    let offline = Transport::tcp("127.0.0.1:4790".into()).listening_at(any);
    assert!(!direct::may_dial(&offline, "127.0.0.1:80"));
    assert!(!direct::may_knock(&offline, &"127.0.0.1:80".parse().unwrap(), false));
    assert!(offline.spots(None, false).iter().all(|s| !s.seen.ip().is_loopback()));
    let here = "127.0.0.1:4790".parse().unwrap();
    let here = Transport::tcp("127.0.0.1:4790".into()).listening_at(here);
    assert!(direct::may_dial(&here, "127.0.0.1:80"));
    assert!(!direct::may_dial(&here, "169.254.169.254:80"));
    let cable = Transport::tcp("169.254.7.7:4790".into()).listening_at(any);
    assert!(direct::may_dial(&cable, "169.254.8.8:4790"));
    assert!(!direct::may_dial(&cable, "127.0.0.1:80"));
    let tor = Transport::tor();
    let onion = format!("{}.onion:4700", "a".repeat(56));
    assert!(direct::may_dial(&tor, &onion));
    assert!(!direct::may_dial(&tcp, &onion), "that would ask the system's resolver");
    for bad in ["198.51.100.7:80", "example.com:80", "short.onion:80", "x.onion:80.onion:1"] {
        assert!(!direct::may_dial(&tor, bad), "{bad}");
    }
}

/// Bob's end of a tunnel to carol, for saying what an honest bob wouldn't.
async fn bobs_mux(t: &Town) -> Arc<Mux> {
    echo(listen(&t.c, &t.id, 5));
    drop(t.to_carol(5).await.unwrap());
    let carol = me(&t.c, &t.id);
    let p = lock(&t.b);
    let ends = &p.node.network(&t.id).unwrap().tunnels.ends;
    ends.iter().find(|((w, _), e)| *w == carol && !e.direct()).unwrap().1.mux.clone()
}

#[tokio::test]
async fn nobody_gets_to_look_around_our_network() {
    // Bob's node won't take part by itself, so all of this is ours.
    let t = Town::new([true, true], false).await;
    lock(&t.b).node.allow_direct(&t.id, false);
    let mux = bobs_mux(&t).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let printer = l.local_addr().unwrap().to_string();
    let reach = Reach { addrs: vec![printer], onion_key: None, ticket: [0; 16] };
    let knocked = || tokio::time::timeout(Duration::from_millis(300), l.accept());

    // Not asked for.
    mux.say(Frame::Direct(Direct::Reach(reach.clone())));
    assert!(knocked().await.is_err());
    // Once for each time carol agreed, and carol doesn't agree again so soon.
    for (i, expected) in [true, false].into_iter().enumerate() {
        mux.say(Frame::Direct(Direct::Willing));
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..3 {
            mux.say(Frame::Direct(Direct::Reach(reach.clone())));
        }
        assert_eq!(knocked().await.is_ok(), expected, "{i}");
        assert!(knocked().await.is_err(), "more than once");
        mux.say(Frame::Direct(Direct::Unwilling));
    }
}

#[tokio::test]
async fn the_wrong_machine_at_a_private_address_is_passed_over() {
    let t = Town::new([true, true], false).await;
    lock(&t.b).node.allow_direct(&t.id, false);
    let mux = bobs_mux(&t).await;
    {
        let mut p = lock(&t.b);
        p.node.allow_direct(&t.id, true);
        // So that bob's node doesn't ask by itself.
        assert!(p.node.network_mut(&t.id).unwrap().ask_direct(&mux).is_some());
    }
    // Somebody else's cxn answers there, and sooner.
    let other = lock(&node(true).await).node.transport.advertised();
    let real = delayed(t.roads[1].addr.clone(), 30).await;
    let reach = Reach { addrs: vec![other, real], onion_key: None, ticket: ticket(&t) };
    direct::reach_out(t.b.clone(), t.id, mux, reach, None).await;
    until(|| t.direct()).await;
    assert_eq!(t.taken(), [0, 1], "found the right one, without help from carol");
}

#[tokio::test]
async fn a_failure_always_takes_as_long() {
    let t = Town::new([true, true], false).await;
    let mux = bobs_mux(&t).await;
    // Refused at once: the asker mustn't see that.
    let reach = Reach { addrs: vec![dead_end().await], onion_key: None, ticket: [0; 16] };
    lock(&t.b).node.allow_direct(&t.id, false);
    lock(&t.b).node.allow_direct(&t.id, true);
    let started = Instant::now();
    direct::reach_out(t.b.clone(), t.id, mux, reach, None).await;
    assert!(started.elapsed() >= direct::REACH);
}
