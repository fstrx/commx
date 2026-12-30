//! Invites that name several addresses, not all of them the host's.

use commx_core::crypto::{room_key_ctx, seal_to};
use commx_core::invite::Invite;
use commx_core::room::{KillMode, MemberInfo, RoomConfig};
use commx_core::wire::{channel_binding, Caps, WireMsg};
use cxn::engine::transport::Transport;
use cxn::{Closed, Happening, Identity, Net, Node, Options};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};

async fn node() -> Node {
    Node::builder().listen("127.0.0.1:0").start().await.unwrap()
}

fn me(name: &str) -> Identity {
    Identity::generate(name)
}

async fn hosted(opts: Options) -> Net {
    node().await.create(me("bob"), opts).await.unwrap()
}

/// An invite to `net`, and the address in it.
fn invite(net: &Net) -> (Invite, String) {
    let i = Invite::decode(&net.invite(None, None).unwrap()).unwrap();
    let addr = i.addr.clone();
    (i, addr)
}

fn at(mut i: Invite, addrs: &[&str]) -> String {
    i.addr = addrs.join(",");
    i.encode()
}

async fn soon<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(20), f).await.expect("took too long")
}

/// A port that takes connections and says nothing. Counts them.
async fn mute() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen = Arc::new(AtomicUsize::new(0));
    let n = seen.clone();
    tokio::spawn(async move {
        let mut all = vec![];
        loop {
            all.push(l.accept().await.unwrap());
            n.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, seen)
}

/// Someone who says to be the host of `i`, but has only their own key to sign
/// with. Lets everybody in.
async fn impostor(i: &Invite) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (host, id) = (i.host, i.room_id);
    tokio::spawn(async move {
        loop {
            let (s, _) = Transport::accept(&l).await.unwrap();
            let t = Transport::tcp("127.0.0.1:1".into());
            let Ok(mut c) = t.respond(Box::new(s)).await else { continue };
            let Ok(WireMsg::JoinReq { member, .. }) = c.reader.recv().await else { continue };
            let host = MemberInfo { name: "bob".into(), id: host };
            let key = seal_to(&member.id.dh_pk, &[7; 32], &room_key_ctx(&id, 0)).unwrap();
            let ok = WireMsg::JoinOk {
                caps: Caps::OURS,
                cfg: RoomConfig::new("lounge", KillMode::HostOnly, 15),
                host_sig: me("bob").sign(&channel_binding(&c.handshake_hash, "host")),
                epoch: 0,
                sealed_key: key,
                members: vec![host.clone(), member],
                host,
                next_seq: 1,
                head: [0; 32],
            };
            let _ = c.writer.send(&ok).await;
        }
    });
    addr
}

/// Another way to `to`, until it's cut.
async fn way(to: String) -> (String, Arc<AtomicBool>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let cut = Arc::new(AtomicBool::new(false));
    let c = cut.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (to, c) = (to.clone(), c.clone());
            tokio::spawn(async move {
                let cut = async {
                    while !c.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                };
                let copy = async {
                    let mut t = TcpStream::connect(to).await?;
                    tokio::io::copy_bidirectional(&mut s, &mut t).await
                };
                tokio::select! {
                    _ = copy => {}
                    _ = cut => {}
                }
            });
        }
    });
    (addr, cut)
}

#[tokio::test]
async fn whoever_else_is_at_an_address_does_not_matter() {
    let net = hosted(Options::new("lounge")).await;
    // Another host altogether, who has never heard of this invite.
    let other = hosted(Options::new("other")).await;
    let (_, stranger) = invite(&other);
    let (mute, _) = mute().await;
    let (i, host) = invite(&net);
    for addrs in [
        [&stranger, "127.0.0.1:1", &mute, &host],
        [&host, &stranger, "nonsense", &mute],
        ["", "127.0.0.1:1", &host, &host],
    ] {
        let one = at(Invite { token: invite(&net).0.token, ..i.clone() }, &addrs);
        let joined = soon(node().await.join(me("alice"), &one)).await;
        let joined = joined.unwrap_or_else(|e| panic!("{addrs:?}: {e:#}"));
        assert_eq!(joined.members()[0].name, "bob");
    }
    // Only strangers: it doesn't work, and says so.
    let e = node().await.join(me("alice"), &at(i.clone(), &[&stranger])).await.err().unwrap();
    assert!(format!("{e:#}").contains("denied"), "{e:#}");
    let e = node().await.join(me("alice"), &at(i.clone(), &["127.0.0.1:1"])).await.err().unwrap();
    assert!(format!("{e:#}").contains("can't reach"), "{e:#}");
    // Nobody gets to make us call the whole world.
    let many = ["127.0.0.1:1", "127.0.0.1:1", "127.0.0.1:1", "127.0.0.1:1", &host];
    assert!(node().await.join(me("alice"), &at(i, &many)).await.is_err());
}

#[tokio::test]
async fn saying_to_be_the_host_is_not_enough() {
    let net = hosted(Options::new("lounge")).await;
    let (i, host) = invite(&net);
    let liar = impostor(&i).await;
    let e = soon(node().await.join(me("alice"), &at(i.clone(), &[&liar]))).await.err().unwrap();
    assert!(format!("{e:#}").contains("host failed identity proof"), "{e:#}");
    // And it doesn't keep us from the real one.
    let there = soon(node().await.join(me("alice"), &at(i, &[&liar, &host]))).await.unwrap();
    soon(async {
        while net.members().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(there.members().len(), 2);
}

#[tokio::test]
async fn a_host_at_a_public_address_is_all_we_need() {
    let net = hosted(Options::new("lounge")).await;
    let (i, host) = invite(&net);
    let (private, seen) = mute().await;
    // Names count as public.
    let name = host.replace("127.0.0.1", "localhost");
    let started = Instant::now();
    soon(node().await.join(me("alice"), &at(i, &[&private, &name]))).await.unwrap();
    if started.elapsed() < Duration::from_secs(1) {
        assert_eq!(seen.load(Ordering::SeqCst), 0, "told somebody else about us");
    }
}

#[tokio::test]
async fn a_no_from_the_host_is_a_no() {
    let mut opts = Options::new("lounge");
    opts.approve = true;
    let net = hosted(opts).await;
    let mut news = net.events();
    let (i, host) = invite(&net);
    let name = host.replace("127.0.0.1", "localhost");
    let code = at(i, &[&host, &name, &host]);
    let asking = tokio::spawn(async move { node().await.join(me("alice"), &code).await });
    let mut knocks = 0;
    let end = Instant::now() + Duration::from_secs(4);
    while let Ok(Ok(e)) = tokio::time::timeout_at(end.into(), news.recv()).await {
        if let Happening::Knock { name, .. } = e {
            knocks += 1;
            net.answer(&name, false).unwrap();
        }
    }
    let e = soon(asking).await.unwrap().err().unwrap();
    assert!(format!("{e:#}").contains("denied"), "{e:#}");
    assert_eq!(knocks, 1, "asked again at the next address");
}

#[tokio::test]
async fn back_by_another_way() {
    let net = hosted(Options::new("lounge")).await;
    let (i, host) = invite(&net);
    let ((one, cut), (two, _)) = (way(host.clone()).await, way(host).await);
    // The first is the only one that works at first.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let later = l.local_addr().unwrap().to_string();
    drop(l);
    let there = soon(node().await.join(me("alice"), &at(i, &[&one, &later]))).await.unwrap();
    let mut news = there.events();
    // A home network was left for another one.
    let l = TcpListener::bind(&later).await.unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let two = two.clone();
            tokio::spawn(async move {
                let mut t = TcpStream::connect(two).await?;
                tokio::io::copy_bidirectional(&mut s, &mut t).await
            });
        }
    });
    cut.store(true, Ordering::SeqCst);
    soon(async { while !matches!(news.recv().await, Ok(Happening::Reconnected)) {} }).await;
}

#[tokio::test]
async fn a_node_for_this_machine_only_opens_nothing() {
    let n = node().await;
    assert_eq!(n.reach(), None);
    let before = n.status();
    let reach = n.open_port().await.unwrap();
    assert_eq!((reach.v4.clone(), reach.v6), (Err(Closed::OnlyHere), None));
    assert_eq!(n.reach(), Some(reach));
    assert_eq!(n.status(), before);
    let net = n.create(me("bob"), Options::new("lounge")).await.unwrap();
    assert!(!invite(&net).1.contains(','));
}
