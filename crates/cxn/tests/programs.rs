//! The API a program uses, and ordinary programs that know nothing of cxn on
//! both ends of it.

use cxn::{Allow, Datagram, Gone, Happening, Identity, Life, Net, Node, Options, Service, Target};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn node() -> Node {
    Node::builder().listen("127.0.0.1:0").start().await.unwrap()
}

/// Bob hosts "lounge", and everybody else named here joins.
async fn lounge(others: &[&str]) -> (Net, Vec<Net>) {
    let bob = node().await;
    let host = bob.create(Identity::generate("bob"), Options::new("Lounge")).await.unwrap();
    let mut nets = Vec::new();
    for name in others {
        let code = host.invite(None, None).unwrap();
        nets.push(node().await.join(Identity::generate(*name), &code).await.unwrap());
    }
    for n in &nets {
        // Everyone has to know everyone.
        while n.members().len() <= others.len() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    (host, nets)
}

/// A program on this machine that answers "<source port>:" and then whatever
/// it's told, until the other side is done.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, from) = l.accept().await.unwrap();
            tokio::spawn(async move {
                s.write_all(&from.port().to_be_bytes()).await?;
                let (mut r, mut w) = s.split();
                tokio::io::copy(&mut r, &mut w).await?;
                w.shutdown().await
            });
        }
    });
    port
}

async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), f).await.expect("took too long")
}

#[tokio::test]
async fn streams_by_name() {
    let (host, nets) = lounge(&["alice", "mika"]).await;
    let (alice, mika) = (&nets[0], &nets[1]);
    let mut port = mika.listen(7000).unwrap();
    assert!(mika.listen(7000).is_err(), "taken");
    assert!(mika.listen(0).is_err(), "that's where services are asked for");

    let (a, m) = soon(async { tokio::join!(alice.connect("MIKA", 7000), port.accept()) }).await;
    let (mut a, mut m) = (a.unwrap(), m.unwrap());
    assert_eq!(mika.name_of(&m.peer()).as_deref(), Some("alice"));
    a.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    m.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");

    assert!(alice.connect("nobody", 1).await.is_err());
    let who = alice.find("mika").unwrap();
    assert_eq!(alice.connect_key(&who, 7001).await.err(), Some(Gone::Refused));

    // They compared lists on the way, so alice's word for mika now counts.
    let me = host.members().into_iter().find(|m| m.name == "mika").unwrap();
    assert_eq!(me.key, who);
    assert!(alice.members().iter().all(|m| m.address.len() == 56 && !m.verified));
    let number = alice.safety_number(&who).unwrap();
    assert_eq!(number, mika.safety_number(&mika.find("alice").unwrap()).unwrap());
    assert_ne!(number, alice.safety_number(&alice.find("bob").unwrap()).unwrap());
    alice.set_verified(&who, true).unwrap();
    assert!(alice.members().iter().all(|m| m.verified == (m.name == "mika")));

    // The host ends it, and everybody is told why.
    let mut heard = alice.events();
    host.leave();
    let why = soon(alice.ended()).await;
    assert!(!why.is_empty());
    assert_eq!(soon(heard.recv()).await.unwrap(), Happening::Ended { reason: why });
    assert!(soon(port.accept()).await.is_none());
    assert!(a.read_u8().await.is_err());
    assert!(alice.invite(None, None).is_err());
}

#[tokio::test]
async fn direct_links_need_both() {
    let (host, nets) = lounge(&["alice", "mika"]).await;
    let (alice, mika) = (&nets[0], &nets[1]);
    let _shared = mika.expose(7000, "echo", Target::Port(echo().await), Allow::Everyone).unwrap();
    let who = alice.find("mika").unwrap();
    let is_direct = |n: &Net| {
        let link = |m: cxn::Member| (m.name, m.direct);
        n.members().into_iter().map(link).collect::<Vec<_>>()
    };
    let known = |a, m| [("bob".to_string(), true), ("alice".into(), a), ("mika".into(), m)];

    assert!(!alice.direct_allowed());
    alice.allow_direct(true);
    soon(alice.connect_key(&who, 7000)).await.unwrap();
    assert_eq!(is_direct(alice), known(false, false));

    mika.allow_direct(true);
    alice.allow_direct(true);
    while !is_direct(alice)[2].1 {
        soon(alice.connect_key(&who, 7000)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(is_direct(alice), known(false, true));
    assert_eq!(is_direct(mika), known(true, false));
    assert!(is_direct(&host)[1].1 && !is_direct(&host)[0].1, "the host's links all are");

    // It ends like any other when the network does.
    let mut s = soon(alice.connect_key(&who, 7000)).await.unwrap();
    host.leave();
    let mut all = Vec::new();
    assert!(soon(s.read_to_end(&mut all)).await.is_err());
}

#[tokio::test]
async fn an_exposed_program_through_a_local_port() {
    let (host, nets) = lounge(&["alice", "mika"]).await;
    let (alice, mika) = (&nets[0], &nets[1]);
    let local = echo().await;
    let for_alice = Allow::Only(HashSet::from([host.find("alice").unwrap()]));
    let exposed = host.expose(8080, "web\x1b[31m", Target::Port(local), for_alice).unwrap();
    let bob = alice.find("bob").unwrap();

    // Alice sees it, and her terminal stays as it is. Mika doesn't see it.
    let seen = soon(alice.services(&bob)).await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].port, seen[0].udp), (8080, false));
    assert!(seen[0].name.starts_with("web") && !seen[0].name.contains('\x1b'));
    assert_eq!(soon(mika.services(&bob)).await.unwrap(), Vec::<Service>::new());
    assert_eq!(mika.connect_key(&bob, 8080).await.err(), Some(Gone::Refused));

    let forward = alice.forward(&bob, 8080, 0).await.unwrap();
    assert!(forward.addr().ip().is_loopback());
    let mut s = TcpStream::connect(forward.addr()).await.unwrap();
    // The program can find out who is calling, though all it sees is a port.
    let port = soon(s.read_u16()).await.unwrap();
    assert_eq!(host_node(&host).caller(port), host.find("alice").ok());
    let data = Arc::new(vec![7u8; 3_000_000]);
    let (mut r, mut w) = s.into_split();
    let sent = data.clone();
    tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        // Done talking, still listening: that has to get through.
        w.shutdown().await.unwrap();
    });
    let mut back = Vec::new();
    soon(r.read_to_end(&mut back)).await.unwrap();
    assert_eq!(back.len(), data.len());
    assert!(back == *data);
    soon(async {
        while host_node(&host).caller(port).is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // Not shared any more: what's open is cut, and nothing new gets in.
    let mut s = TcpStream::connect(forward.addr()).await.unwrap();
    soon(s.read_u16()).await.unwrap();
    drop(exposed);
    assert_eq!(soon(s.read_u8()).await.unwrap_err().kind(), ErrorKind::ConnectionReset);
    assert_eq!(alice.connect_key(&bob, 8080).await.err(), Some(Gone::Refused));
}

#[tokio::test]
async fn a_cut_never_looks_like_the_end() {
    let (host, nets) = lounge(&["alice"]).await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let _exposed = host.expose(80, "", Target::Port(port), Allow::Everyone).unwrap();
    let forward = nets[0].forward(&host.find("bob").unwrap(), 80, 0).await.unwrap();

    // The program crashes halfway through its answer.
    let mut s = TcpStream::connect(forward.addr()).await.unwrap();
    let (mut theirs, _) = soon(l.accept()).await.unwrap();
    theirs.write_all(b"half of").await.unwrap();
    let mut buf = [0u8; 7];
    soon(s.read_exact(&mut buf)).await.unwrap();
    theirs.set_zero_linger().unwrap();
    drop(theirs);
    assert_eq!(soon(s.read_u8()).await.unwrap_err().kind(), ErrorKind::ConnectionReset);

    // The network ends halfway through.
    let mut s = TcpStream::connect(forward.addr()).await.unwrap();
    let (mut theirs, _) = soon(l.accept()).await.unwrap();
    theirs.write_all(b"half of").await.unwrap();
    soon(s.read_exact(&mut buf)).await.unwrap();
    host.leave();
    assert_eq!(soon(s.read_u8()).await.unwrap_err().kind(), ErrorKind::ConnectionReset);
    // And the port goes with it.
    soon(async {
        while TcpStream::connect(forward.addr()).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_program_that_isnt_running() {
    let (host, nets) = lounge(&["alice"]).await;
    let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let _exposed = host.expose(80, "", Target::Port(nobody), Allow::Everyone).unwrap();
    let bob = nets[0].find("bob").unwrap();
    assert_eq!(soon(nets[0].connect_key(&bob, 80)).await.err(), Some(Gone::NoProgram));
}

/// Ask a SOCKS5 proxy for something. `Err` is its answer when it's no.
async fn socks(at: std::net::SocketAddr, host: &str, port: u16) -> Result<TcpStream, u8> {
    let mut s = TcpStream::connect(at).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut two = [0u8; 2];
    s.read_exact(&mut two).await.unwrap();
    assert_eq!(two, [5, 0]);
    let mut ask = vec![5, 1, 0];
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            ask.push(1);
            ask.extend(ip.octets());
        }
        Err(_) => {
            ask.extend([3, host.len() as u8]);
            ask.extend(host.as_bytes());
        }
    }
    ask.extend(port.to_be_bytes());
    s.write_all(&ask).await.unwrap();
    let mut answer = [0u8; 10];
    soon(s.read_exact(&mut answer)).await.unwrap();
    if answer[1] == 0 {
        Ok(s)
    } else {
        Err(answer[1])
    }
}

#[tokio::test]
async fn socks_leads_to_members_and_nowhere_else() {
    let (host, nets) = lounge(&["alice"]).await;
    let local = echo().await;
    let _exposed = host.expose(80, "", Target::Port(local), Allow::Everyone).unwrap();
    let node = host_node(&nets[0]);
    let proxy = node.socks(0).await.unwrap();
    let key = nets[0].members().into_iter().find(|m| m.name == "bob").unwrap().address;

    for name in ["bob.lounge.cxn", "Bob.Lounge.cxn.alt", &key] {
        let mut s = socks(proxy.addr(), name, 80).await.unwrap();
        s.read_u16().await.unwrap();
        s.write_all(b"hey").await.unwrap();
        let mut buf = [0u8; 3];
        soon(s.read_exact(&mut buf)).await.unwrap();
        assert_eq!(&buf, b"hey", "{name}");
    }
    // The echo program itself is on this machine, and stays out of reach.
    for (name, port, code) in [
        ("127.0.0.1", local, 8),
        ("localhost", local, 2),
        ("bob.lounge", 80, 2),
        ("example.com", 80, 2),
        ("bob.elsewhere.cxn", 80, 2),
        ("mika.lounge.cxn", 80, 2),
        ("bob.lounge.cxn", 81, 5),
    ] {
        assert_eq!(socks(proxy.addr(), name, port).await.err(), Some(code), "{name}:{port}");
    }
    drop(proxy);
}

#[tokio::test]
async fn names_are_ours_to_choose() {
    let (host, nets) = lounge(&["alice"]).await;
    assert_eq!(nets[0].label(), "lounge");
    let node = host_node(&host);
    let second = node.create(Identity::generate("bob"), Options::new("lounge")).await.unwrap();
    assert_eq!(second.label(), "lounge-2");
    assert!(second.rename("lounge").is_err());
    assert!(second.rename("a--b").is_err() && second.rename("a.b").is_err());
    assert!(second.rename("cxn").is_err());
    let odd = node.create(Identity::generate("bob"), Options::new("cxn")).await.unwrap();
    assert_eq!(odd.label(), "cxn-2");
    assert!(odd.members().iter().all(|m| node.resolve(&m.host).is_ok()));
    odd.rename("odd").unwrap();
    second.rename("Work").unwrap();
    assert_eq!(
        node.networks().iter().map(|n| n.label()).collect::<Vec<_>>(),
        ["lounge", "odd", "work"]
    );
    let (net, who) = node.resolve("bob.work").unwrap();
    assert_eq!((net.label().as_str(), net.name_of(&who).as_deref()), ("work", Some("bob")));
    assert!(node.resolve("bob.nowhere").is_err());
}

#[tokio::test]
async fn it_all_ends_with_the_node() {
    let (host, nets) = lounge(&["alice"]).await;
    let invite = host.invite(None, None).unwrap();
    let addr = host_node(&host).status().replace("tcp ", "");
    assert!(TcpStream::connect(&addr).await.is_ok());
    drop(host);
    soon(nets[0].ended()).await;
    soon(async {
        while TcpStream::connect(&addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(node().await.join(Identity::generate("mika"), &invite).await.is_err());
}

fn host_node(net: &Net) -> Node {
    net.node().clone()
}

/// A website that answers whatever it's told to, and reports what it was
/// asked.
async fn site(answer: &'static [u8]) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let _ = s.write_all(answer).await;
                let mut heard = Vec::new();
                // Everything that ever arrives on this connection.
                let _ = s.read_to_end(&mut heard).await;
                let _ = tx.send(String::from_utf8_lossy(&heard).into_owned());
            });
        }
    });
    (port, rx)
}

/// Everything the proxy answers to this. An error shows up as "RESET".
async fn proxied(at: std::net::SocketAddr, ask: &str) -> String {
    let mut s = TcpStream::connect(at).await.unwrap();
    s.write_all(ask.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    let end = soon(s.read_to_end(&mut all)).await;
    let all = String::from_utf8_lossy(&all).into_owned();
    if end.is_err() {
        return format!("{all}RESET");
    }
    all
}

#[tokio::test]
async fn a_browser_gets_to_websites_and_nowhere_else() {
    let (host, nets) = lounge(&["alice"]).await;
    let (local, mut heard) =
        site(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nAlt-Svc: h3\r\nX: y\r\n\r\nhello")
            .await;
    let _exposed = host.expose(8080, "", Target::Port(local), Allow::Everyone).unwrap();
    let web = host_node(&nets[0]).web("bob.lounge", 8080).await.unwrap();
    assert!(web.addr().ip().is_loopback());

    // From the start page to the site.
    let start = proxied(web.addr(), "GET http://cxn.localhost/ HTTP/1.1\r\n\r\n").await;
    assert!(start.contains("Location: http://bob--lounge.localhost:8080/\r\n"), "{start}");

    let ask = "POST http://bob--lounge.localhost:8080/a?b HTTP/1.1\r\nHost: other\r\n\
               Proxy-Connection: keep-alive\r\nCookie: c=d\r\nContent-Length: 4\r\n\r\nbody";
    // The browser asks for something of Alice's own on the same connection:
    // Bob's program must not get to see that.
    let next = "GET http://alice--lounge.localhost/ HTTP/1.1\r\nCookie: secret\r\n\r\n";
    let mut s = TcpStream::connect(web.addr()).await.unwrap();
    s.write_all(ask.as_bytes()).await.unwrap();
    let mut buf = vec![0; 4096];
    let n = soon(s.read(&mut buf)).await.unwrap();
    let got = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(got.starts_with("HTTP/1.1 200 OK\r\nX: y\r\nConnection: close\r\n\r\n"), "{got}");
    s.write_all(next.as_bytes()).await.unwrap();
    let got = soon(heard.recv()).await.unwrap();
    assert_eq!(
        got,
        "POST /a?b HTTP/1.1\r\nHost: bob--lounge.localhost:8080\r\nCookie: c=d\r\n\
         Content-Length: 4\r\nConnection: close\r\n\r\nbody"
    );

    // WebSockets and HTTPS get a tunnel, to the same places.
    let mut s = TcpStream::connect(web.addr()).await.unwrap();
    s.write_all(b"CONNECT bob--lounge.localhost:8080 HTTP/1.1\r\n\r\n").await.unwrap();
    let ok = b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK";
    let mut got = vec![0; ok.len()];
    soon(s.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, ok);
    drop(s);
    assert_eq!(soon(heard.recv()).await.unwrap(), "");

    // Nowhere else, however it's asked. `local` is on this machine.
    for no in [
        format!("GET http://127.0.0.1:{local}/ HTTP/1.1\r\n\r\n"),
        format!("GET http://localhost:{local}/ HTTP/1.1\r\n\r\n"),
        format!("GET http://[::1]:{local}/ HTTP/1.1\r\n\r\n"),
        format!("GET http://bob--lounge.localhost@127.0.0.1:{local}/ HTTP/1.1\r\n\r\n"),
        format!("CONNECT 127.0.0.1:{local} HTTP/1.1\r\n\r\n"),
        format!("CONNECT localhost:{local} HTTP/1.1\r\n\r\n"),
        "GET http://example.com/ HTTP/1.1\r\n\r\n".into(),
        "GET http://nobody--lounge.localhost/ HTTP/1.1\r\n\r\n".into(),
        // What a page in an ordinary browser can send.
        "GET / HTTP/1.1\r\nHost: bob--lounge.localhost:8080\r\n\r\n".into(),
        "GET /http://bob--lounge.localhost:8080/ HTTP/1.1\r\nHost: x\r\n\r\n".into(),
    ] {
        let got = proxied(web.addr(), &no).await;
        assert!(got.starts_with("HTTP/1.1 403 "), "{no}: {got}");
    }
    let closed = proxied(web.addr(), "GET http://bob--lounge.localhost:81/ HTTP/1.1\r\n\r\n").await;
    assert!(closed.starts_with("HTTP/1.1 502 ") && closed.contains("Nothing is shared"));
    for unclear in [
        "Transfer-Encoding: chunked",
        "Content-Length: 1\r\nContent-Length: 2",
        "Content-Length: +1",
    ] {
        let ask = format!("POST http://bob--lounge.localhost:8080/ HTTP/1.1\r\n{unclear}\r\n\r\n");
        assert!(proxied(web.addr(), &ask).await.starts_with("HTTP/1.1 411 "), "{unclear}");
    }
    assert!(heard.try_recv().is_err(), "none of that reached the program");
}

#[tokio::test]
async fn a_site_cannot_answer_for_another() {
    let (host, nets) = lounge(&["alice"]).await;
    for sly in [
        // Heads a browser may read differently than we do.
        &b"HTTP/1.1 200 OK\r\nX: y\nConnection: keep-alive\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nX: y\r\n folded\r\n\r\n",
        b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        b"just text, no head\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nand then nothing",
    ] {
        let (local, _heard) = site(sly).await;
        let _exposed = host.expose(80, "", Target::Port(local), Allow::Everyone).unwrap();
        let web = host_node(&nets[0]).web("bob.lounge", 80).await.unwrap();
        let mut s = TcpStream::connect(web.addr()).await.unwrap();
        s.write_all(b"GET http://bob--lounge.localhost/ HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0; 100];
        let said = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await;
        assert!(!matches!(said, Ok(Ok(1..))), "{}", String::from_utf8_lossy(&buf));
    }
}

#[tokio::test]
async fn datagrams_by_key() {
    let (host, nets) = lounge(&["alice", "mika"]).await;
    let (alice, mika) = (&nets[0], &nets[1]);
    let game = mika.datagrams(27015, Life::Ms250).unwrap();
    assert!(mika.datagrams(27015, Life::Ms250).is_err(), "taken");
    let mine = alice.datagrams(0, Life::default()).unwrap();
    let (a, m) = (mika.find("alice").unwrap(), alice.find("mika").unwrap());
    mine.send_to(&m, 27015, b"hello").await.unwrap();
    let got = soon(game.recv()).await.unwrap();
    assert_eq!(got, Datagram { from: a, port: mine.port(), bytes: b"hello".to_vec() });
    game.send_to(&got.from, got.port, b"hi").await.unwrap();
    let back = soon(mine.recv()).await.unwrap();
    assert_eq!((back.from, back.port, &back.bytes[..]), (m, 27015, &b"hi"[..]));
    let too_big = mine.send_to(&m, 1, &[0; cxn::MAX_DATAGRAM + 1]).await;
    assert_eq!(too_big, Err(Gone::TooBig));

    host.leave();
    assert_eq!(soon(game.recv()).await, None);
    assert_eq!(soon(mine.recv()).await, None);
    assert!(matches!(mine.send_to(&m, 27015, b"hello").await, Err(Gone::Network(_))));
}

/// A game server that knows nothing of cxn: tells players apart by address,
/// and answers "<source port>:" and what they said.
async fn server(ip: &str) -> u16 {
    let s = UdpSocket::bind((ip, 0)).await.unwrap();
    let port = s.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0; 2000];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            let all = [&from.port().to_be_bytes()[..], &buf[..n]].concat();
            let _ = s.send_to(&all, from).await;
        }
    });
    port
}

/// A game that sends until there's an answer, as they do. Returns the source
/// port the server saw.
async fn play(at: std::net::SocketAddr, say: &[u8]) -> (UdpSocket, u16) {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.connect(at).await.unwrap();
    let port = say_until_heard(&s, say).await;
    (s, port)
}

async fn say_until_heard(s: &UdpSocket, say: &[u8]) -> u16 {
    let mut buf = [0; 2000];
    soon(async {
        loop {
            let _ = s.send(say).await;
            let answer = tokio::time::timeout(Duration::from_millis(500), s.recv(&mut buf)).await;
            if let Ok(Ok(n)) = answer {
                assert_eq!(&buf[2..n], say);
                return u16::from_be_bytes([buf[0], buf[1]]);
            }
        }
    })
    .await
}

#[tokio::test]
async fn a_game_through_a_local_port() {
    let (host, nets) = lounge(&["alice", "mika"]).await;
    let (alice, mika) = (&nets[0], &nets[1]);
    let (bob, a) = (alice.find("bob").unwrap(), host.find("alice").unwrap());
    // Only on IPv6 is fine, too, where there is any.
    for ip in ["127.0.0.1", "::1"] {
        if UdpSocket::bind((ip, 0)).await.is_err() {
            continue;
        }
        let target = Target::Port(server(ip).await);
        let for_alice = Allow::Only([a].into());
        let shared = host.expose_udp(27015, "game", target, for_alice, Life::Second).unwrap();
        let listed = [Service { port: 27015, udp: true, name: "game".into() }];
        assert_eq!(soon(alice.services(&bob)).await.unwrap(), listed);
        assert_eq!(soon(mika.services(&bob)).await.unwrap(), []);

        // Two players behind alice are two players.
        let map = alice.forward_udp(&bob, 27015, 0, Life::Second).await.unwrap();
        let (one, port1) = play(map.addr(), b"one").await;
        let (_two, port2) = play(map.addr(), b"two").await;
        assert_ne!(port1, port2);
        assert_eq!(say_until_heard(&one, &[7; 1190]).await, port1, "still the same one");
        for port in [port1, port2] {
            assert_eq!(host_node(&host).caller_udp(port), Some(a));
            assert_eq!(host_node(&host).caller(port), None, "that's TCP");
        }
        // Mika isn't one.
        let map = mika.forward_udp(&bob, 27015, 0, Life::Second).await.unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(b"three", map.addr()).await.unwrap();
        let mut buf = [0; 100];
        let heard = tokio::time::timeout(Duration::from_millis(700), s.recv(&mut buf)).await;
        assert!(heard.is_err());

        // No longer shared: silence, and the port is free at once.
        drop(shared);
        while one.try_recv(&mut buf).is_ok() {}
        one.send(b"anyone?").await.unwrap();
        let heard = tokio::time::timeout(Duration::from_millis(300), one.recv(&mut buf)).await;
        assert!(heard.is_err());
    }
}

/// Of the member's other ports, none can talk to a program here.
#[tokio::test]
async fn only_the_port_it_asked_may_answer() {
    let (host, nets) = lounge(&["alice"]).await;
    let alice = &nets[0];
    let bob = alice.find("bob").unwrap();
    let (game, other) =
        (host.datagrams(5, Life::Second).unwrap(), host.datagrams(6, Life::Second).unwrap());
    let map = alice.forward_udp(&bob, 5, 0, Life::Second).await.unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(b"hi", map.addr()).await.unwrap();
    let got = soon(game.recv()).await.unwrap();
    other.send_to(&got.from, got.port, b"wrong").await.unwrap();
    game.send_to(&got.from, got.port, b"right").await.unwrap();
    let mut buf = [0; 100];
    let (n, from) = soon(s.recv_from(&mut buf)).await.unwrap();
    assert_eq!((&buf[..n], from), (&b"right"[..], map.addr()));

    // It ends with the network.
    let at = map.addr();
    host.leave();
    soon(alice.ended()).await;
    soon(async {
        while UdpSocket::bind(at).await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}
