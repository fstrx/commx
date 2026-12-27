//! The API a program uses, and ordinary programs that know nothing of cxn on
//! both ends of it.

use cxn::{Allow, Gone, Happening, Identity, Net, Node, Options, Service, Target};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
    second.rename("Work").unwrap();
    assert_eq!(node.networks().iter().map(|n| n.label()).collect::<Vec<_>>(), ["lounge", "work"]);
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
