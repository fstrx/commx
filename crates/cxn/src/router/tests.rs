//! Against routers made up here: one per protocol, with the manners of real
//! ones, and some without any.

use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const OUTSIDE: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// What a made up router is like.
#[derive(Clone)]
struct Manners {
    outside: Ipv4Addr,
    pcp: bool,
    /// Ports that are somebody else's already.
    taken: Vec<u16>,
    /// The same, but only for UDP.
    taken_udp: Vec<u16>,
    /// UPnP: only knows ports that stay open for good.
    forever: bool,
    /// UPnP: the answer comes in pieces.
    chunked: bool,
    refuses: bool,
}

impl Default for Manners {
    fn default() -> Self {
        Self {
            outside: OUTSIDE,
            pcp: false,
            taken: vec![],
            taken_udp: vec![],
            forever: false,
            chunked: false,
            refuses: false,
        }
    }
}

impl Manners {
    fn taken(&self, udp: bool, port: u16) -> bool {
        self.taken.contains(&port) || udp && self.taken_udp.contains(&port)
    }
}

/// (is it UDP, port outside) → (port inside, lease)
type Ports = Arc<Mutex<HashMap<(bool, u16), (u16, u32)>>>;

struct Fake {
    router: Router,
    ports: Ports,
    holes: Arc<Mutex<HashMap<u16, String>>>,
}

async fn silence() -> SocketAddrV4 {
    // Bound but never read, so it's not an error either.
    let s = UdpSocket::bind((HERE, 0)).await.unwrap();
    let at = v4(s.local_addr().unwrap());
    tokio::spawn(async move {
        let _s = s;
        std::future::pending::<()>().await
    });
    at
}

fn v4(a: SocketAddr) -> SocketAddrV4 {
    match a {
        SocketAddr::V4(a) => a,
        SocketAddr::V6(_) => panic!(),
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes(b[..2].try_into().unwrap())
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

/// NAT-PMP and PCP, as the RFCs have it.
fn pmp_answer(m: &Manners, ports: &Ports, b: &[u8]) -> Option<Vec<u8>> {
    let mut ports = hold(ports);
    // The next free port from the one that was asked for.
    let mut give = |udp: bool, inside: u16, want: u16, lease: u32| {
        if m.refuses {
            return 0;
        }
        if lease == 0 {
            ports.retain(|k, v| !(k.0 == udp && v.0 == inside));
            return 0;
        }
        let have = ports.iter().find(|(k, v)| k.0 == udp && v.0 == inside).map(|(k, _)| k.1);
        let at = have.unwrap_or_else(|| (want..).find(|p| !m.taken(udp, *p)).unwrap());
        ports.insert((udp, at), (inside, lease));
        at
    };
    if b[0] == 2 {
        if !m.pcp {
            return Some(vec![0, 128, 0, 1, 0, 0, 0, 9]);
        }
        assert_eq!(b[8..24], HERE.to_ipv6_mapped().octets(), "says who it is");
        let lease = be32(&b[4..]).min(1200);
        let code = if m.refuses && b[1] == 1 { 2 } else { 0 };
        let mut out = vec![2, 128 | b[1], 0, code];
        out.extend(lease.to_be_bytes());
        out.extend([0; 16]);
        if b[1] == 1 {
            let at = give(b[36] == 17, be16(&b[40..]), be16(&b[42..]), lease);
            out.extend(&b[24..42]);
            out.extend(at.to_be_bytes());
            out.extend(m.outside.to_ipv6_mapped().octets());
        }
        return Some(out);
    }
    if m.pcp {
        return Some(vec![2, 128, 0, 1, 0, 0, 0, 0]);
    }
    let code = if m.refuses && b[1] != 0 { 2 } else { 0 };
    let mut out = vec![0, 128 | b[1], 0, code, 0, 0, 0, 9];
    if b[1] == 0 {
        out.extend(m.outside.octets());
    } else {
        let lease = be32(&b[8..]);
        let at = give(b[1] == 1, be16(&b[4..]), be16(&b[6..]), lease);
        out.extend(&b[4..6]);
        out.extend(at.to_be_bytes());
        out.extend(lease.to_be_bytes());
    }
    Some(out)
}

async fn pmp_router(m: Manners) -> Fake {
    let s = UdpSocket::bind((HERE, 0)).await.unwrap();
    let pmp = v4(s.local_addr().unwrap());
    let ports = Ports::default();
    let p = ports.clone();
    tokio::spawn(async move {
        let mut buf = [0; 1100];
        let mut first = true;
        loop {
            let (n, from) = s.recv_from(&mut buf).await.unwrap();
            // Packets get lost.
            if std::mem::take(&mut first) {
                continue;
            }
            // Nonsense first: it must be skipped.
            s.send_to(&[7; 3], from).await.unwrap();
            if let Some(a) = pmp_answer(&m, &p, &buf[..n]) {
                if a[..2] == [2, 129] {
                    // An answer to somebody else's question.
                    let mut other = a.clone();
                    other[24] ^= 1;
                    other[42] ^= 1;
                    s.send_to(&other, from).await.unwrap();
                }
                s.send_to(&a, from).await.unwrap();
            }
        }
    });
    Fake { router: Router { pmp, ssdp: silence().await }, ports, holes: Arc::default() }
}

const DESCRIPTION: &str =
    "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\">
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
<controlURL>/ctl/L3F</controlURL></service></serviceList>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/unused</controlURL></service><service>
<serviceType> urn:schemas-upnp-org:service:WANIPConnection:1 </serviceType>
<controlURL>ctl/IPConn?a=1&amp;b=2</controlURL></service><service>
<serviceType>urn:schemas-upnp-org:service:WANIPv6FirewallControl:1</serviceType>
<controlURL>/ctl/IP6FCtl</controlURL></service></serviceList></device></root>";

fn soap(
    m: &Manners,
    fake: &(Ports, Arc<Mutex<HashMap<u16, String>>>),
    req: &str,
) -> Result<String, u16> {
    let action = req.split("#").nth(1).unwrap().split('"').next().unwrap();
    let arg = |k: &str| {
        let (a, b) = (format!("<{k}>"), format!("</{k}>"));
        req.split(&a).nth(1).unwrap().split(&b).next().unwrap().to_string()
    };
    let mut ports = hold(&fake.0);
    let mut holes = hold(&fake.1);
    let key = || (arg("NewProtocol") == "UDP", arg("NewExternalPort").parse::<u16>().unwrap());
    Ok(match action {
        "GetExternalIPAddress" => {
            format!("<NewExternalIPAddress>{}</NewExternalIPAddress>", m.outside)
        }
        "GetSpecificPortMappingEntry" if m.taken(key().0, key().1) => {
            "<NewInternalPort>80</NewInternalPort><NewInternalClient>192.168.1.9</NewInternalClient>".into()
        }
        "GetSpecificPortMappingEntry" => {
            let (inside, _) = ports.get(&key()).ok_or(714u16)?;
            format!("<NewInternalPort>{inside}</NewInternalPort><NewInternalClient>{HERE}</NewInternalClient>")
        }
        "AddPortMapping" => {
            assert!(!m.taken(key().0, key().1), "took somebody's port");
            assert_eq!(arg("NewInternalClient"), HERE.to_string());
            let lease = arg("NewLeaseDuration").parse().unwrap();
            if m.refuses {
                return Err(606);
            }
            if m.forever && lease != 0 {
                return Err(725);
            }
            ports.insert(key(), (arg("NewInternalPort").parse().unwrap(), lease));
            String::new()
        }
        "DeletePortMapping" => {
            assert!(!m.taken(key().0, key().1), "closed somebody's port");
            ports.remove(&key()).ok_or(714u16)?;
            String::new()
        }
        "AddPinhole" => {
            let id = holes.len() as u16 + 7;
            holes.insert(id, format!("{} {}", arg("InternalClient"), arg("Protocol")));
            format!("<UniqueID>{id}</UniqueID>")
        }
        "UpdatePinhole" => {
            holes.get(&arg("UniqueID").parse().unwrap()).ok_or(704u16)?;
            String::new()
        }
        "DeletePinhole" => {
            holes.remove(&arg("UniqueID").parse().unwrap()).ok_or(704u16)?;
            String::new()
        }
        _ => return Err(401),
    })
}

async fn upnp_router(m: Manners) -> Fake {
    let web = TcpListener::bind((HERE, 0)).await.unwrap();
    let at = web.local_addr().unwrap();
    let ssdp = UdpSocket::bind((HERE, 0)).await.unwrap();
    let router = Router { pmp: silence().await, ssdp: v4(ssdp.local_addr().unwrap()) };
    tokio::spawn(async move {
        let mut buf = [0; 2000];
        loop {
            let (n, from) = ssdp.recv_from(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"M-SEARCH * HTTP/1.1\r\n"));
            // Somewhere else, then nonsense, then the truth.
            for to in
                ["http://10.9.8.7:80/x".into(), "nonsense".into(), format!("http://{at}/d.xml")]
            {
                let a = format!("HTTP/1.1 200 OK\r\nST: x\r\nLocation: {to}\r\n\r\n");
                ssdp.send_to(a.as_bytes(), from).await.unwrap();
            }
        }
    });
    let state = (Ports::default(), Arc::default());
    let (ports, holes) = state.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = web.accept().await.unwrap();
            let mut req = vec![];
            let whole = |r: &[u8]| {
                let r = String::from_utf8_lossy(r).into_owned();
                let (head, body) = r.split_once("\r\n\r\n")?;
                let len = head.split("Content-Length: ").nth(1);
                let len = len.map_or(0, |l| l.lines().next().unwrap().parse().unwrap());
                (body.len() >= len).then_some(r.clone())
            };
            let req = loop {
                let mut buf = [0; 4096];
                let n = s.read(&mut buf).await.unwrap();
                req.extend(&buf[..n]);
                if let Some(r) = whole(&req) {
                    break r;
                }
            };
            let (status, body) = match req.split(' ').nth(1).unwrap() {
                "/d.xml" => (200, DESCRIPTION.to_string()),
                "/ctl/unused" => (500, "<errorCode>501</errorCode>".into()),
                "/ctl/IPConn?a=1&b=2" | "/ctl/IP6FCtl" => match soap(&m, &state, &req) {
                    Ok(b) => (200, format!("<s:Envelope><s:Body><u:R>{b}</u:R></s:Body></s:Envelope>")),
                    Err(c) => (500, format!("<s:Fault><detail><UPnPError><errorCode>{c}</errorCode></UPnPError></detail></s:Fault>")),
                },
                other => panic!("{other}"),
            };
            let out = if m.chunked {
                let (a, b) = body.split_at(body.len() / 2);
                format!(
                    "HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{a}\r\n{:X};x=y\r\n{b}\r\n0\r\n\r\n",
                    a.len(),
                    b.len()
                )
            } else {
                format!("HTTP/1.1 {status} X\r\nCONTENT-LENGTH: {}\r\n\r\n{body}", body.len())
            };
            s.write_all(out.as_bytes()).await.unwrap();
            // And it keeps the connection open, asked or not.
            tokio::spawn(async move { s.read(&mut [0; 1]).await });
        }
    });
    Fake { router, ports, holes }
}

const PORT: u16 = 4790;

impl Fake {
    fn open(&self) -> Open {
        let router = self.router;
        Open::start_with(SocketAddr::new([0, 0, 0, 0].into(), PORT), true, move || Some(router))
    }

    fn ports(&self) -> Vec<(bool, u16, u16)> {
        let mut all: Vec<_> = hold(&self.ports).iter().map(|(k, v)| (k.0, k.1, v.0)).collect();
        all.sort();
        all
    }
}

fn outside(port: u16) -> Result<SocketAddr, Closed> {
    Ok(SocketAddr::new(OUTSIDE.into(), port))
}

#[tokio::test]
async fn every_kind_of_router_opens_both_ports_and_closes_them() {
    let pcp = Manners { pcp: true, ..Default::default() };
    let forever = Manners { forever: true, ..Default::default() };
    let chunked = Manners { chunked: true, ..Default::default() };
    let all = [
        ("NAT-PMP", pmp_router(Manners::default()).await),
        ("PCP", pmp_router(pcp).await),
        ("UPnP", upnp_router(Manners::default()).await),
        ("UPnP without leases", upnp_router(forever).await),
        ("UPnP in pieces", upnp_router(chunked).await),
    ];
    let each = all.map(|(name, fake)| async move {
        let open = fake.open();
        let reach = open.reach().await;
        assert_eq!(reach.v4, outside(PORT), "{name}");
        assert_eq!(reach.v6, None, "{name}: we don't listen there");
        assert_eq!(fake.ports(), [(false, PORT, PORT), (true, PORT, PORT)], "{name}");
        assert_eq!(open.now(), Some(reach), "{name}");
        open.close().await;
        assert_eq!(fake.ports(), [], "{name}: left open");
    });
    for e in each.map(tokio::spawn) {
        e.await.unwrap();
    }
}

#[tokio::test]
async fn somebody_elses_port_stays_theirs() {
    let taken = Manners { taken: vec![PORT], ..Default::default() };
    // An invite names one port, so one that's only free for TCP is no use.
    let half = Manners { taken_udp: vec![PORT], ..Default::default() };
    let half_pcp = Manners { pcp: true, ..half.clone() };
    for fake in [
        pmp_router(taken.clone()).await,
        upnp_router(taken).await,
        pmp_router(half).await,
        pmp_router(half_pcp).await,
    ] {
        let open = fake.open();
        let at = open.reach().await.v4.unwrap();
        assert_ne!(at.port(), PORT);
        assert_eq!(fake.ports(), [(false, at.port(), PORT), (true, at.port(), PORT)]);
        open.close().await;
        assert_eq!(fake.ports(), []);
    }
}

#[tokio::test]
async fn an_address_that_leads_nowhere_is_no_use() {
    for outside in [[100, 72, 1, 2], [192, 168, 0, 2], [10, 0, 0, 7]] {
        let m = Manners { outside: outside.into(), ..Default::default() };
        for fake in [pmp_router(m.clone()).await, upnp_router(m).await] {
            let open = fake.open();
            assert_eq!(open.reach().await.v4, Err(Closed::Shared), "{outside:?}");
            assert_eq!(fake.ports(), [], "closed again");
        }
    }
}

#[tokio::test]
async fn it_says_why_not() {
    let no = Manners { refuses: true, ..Default::default() };
    let pcp = Manners { pcp: true, ..no.clone() };
    for fake in [pmp_router(no.clone()).await, pmp_router(pcp).await, upnp_router(no).await] {
        let why = fake.open().reach().await.v4;
        assert_eq!(why, Err(Closed::Refused("it isn't allowed to".into())));
        assert_eq!(fake.ports(), []);
    }
    let mute = Router { pmp: silence().await, ssdp: silence().await };
    let any = SocketAddr::new([0, 0, 0, 0].into(), PORT);
    let why = |o: Open| async move { o.reach().await.v4.unwrap_err() };
    assert_eq!(why(Open::start_with(any, true, move || Some(mute))).await, Closed::Unwilling);
    assert_eq!(why(Open::start_with(any, true, || None)).await, Closed::NoRouter);
    let here = SocketAddr::new(HERE.into(), PORT);
    let asked = || panic!("nothing to ask it for");
    assert_eq!(why(Open::start_with(here, true, asked)).await, Closed::OnlyHere);
}

#[tokio::test]
async fn dropping_it_closes_the_port_too() {
    let fake = pmp_router(Manners::default()).await;
    let open = fake.open();
    open.reach().await.v4.unwrap();
    assert_eq!(fake.ports().len(), 2);
    drop(open);
    for _ in 0..100 {
        if fake.ports().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("still open");
}

#[tokio::test]
async fn a_router_that_forgot_is_told_again() {
    let fake = upnp_router(Manners::default()).await;
    let listen = SocketAddr::new([0, 0, 0, 0].into(), PORT);
    let router = fake.router;
    let mut keeper = Keeper {
        listen,
        udp: true,
        router: Box::new(move || Some(router)),
        nonce: [1; 12],
        now: None,
    };
    let ip = Ipv6Addr::new(0x2a00, 1, 2, 3, 4, 5, 6, 7);
    assert_eq!(keeper.refresh().await.v4, outside(PORT));
    assert!(keeper.refresh_v6(ip).await);
    let holes = || hold(&fake.holes).values().cloned().collect::<HashSet<_>>();
    let both = HashSet::from([format!("{ip} 6"), format!("{ip} 17")]);
    assert_eq!(holes(), both);
    assert!(keeper.refresh_v6(ip).await);
    assert_eq!(holes(), both, "the same ones, for longer");

    // It was switched off and on.
    hold(&fake.ports).clear();
    hold(&fake.holes).clear();
    assert_eq!(keeper.refresh().await.v4, outside(PORT));
    assert!(keeper.refresh_v6(ip).await);
    assert_eq!(fake.ports().len(), 2);
    assert_eq!(holes(), both);

    // We have another address now.
    let other = Ipv6Addr::new(0x2a00, 1, 2, 3, 9, 9, 9, 9);
    assert!(keeper.refresh_v6(other).await);
    assert_eq!(holes(), HashSet::from([format!("{other} 6"), format!("{other} 17")]));
    keeper.close().await;
    assert_eq!((fake.ports(), holes()), (vec![], HashSet::new()));
}

#[test]
fn addresses_everyone_can_get_to() {
    let yes = ["93.184.216.34", "100.63.0.1", "100.128.0.1", "2a00:1::1", "::ffff:8.8.8.8"];
    let no = [
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.1",
        "127.0.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "198.18.0.1",
        "192.0.2.1",
        "::1",
        "fe80::1",
        "fd00::1",
        "2001:db8::1",
        "::",
        "::ffff:10.0.0.1",
        "ff02::1",
    ];
    for (ips, want) in [(&yes[..], true), (&no[..], false)] {
        for ip in ips {
            assert_eq!(is_public(ip.parse().unwrap()), want, "{ip}");
        }
    }
}
