//! A network with no chat on it: two or three nodes in one process, and a
//! program that only writes down what it's told.

use commx_core::chain::Body;
use commx_core::identity::Identity;
use commx_core::invite::Invite;
use commx_core::pending::Kind;
use commx_core::room::{KillMode, RoomConfig};
use commx_core::wire::WireMsg;
use commx_core::RoomId;
use cxn::engine::transport::Transport;
use cxn::engine::{lock, pump, App, Event, Node, PeerKind, Shared};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

struct Notebook {
    node: Node,
    seen: Vec<String>,
}

impl App for Notebook {
    type Work = ();

    fn node(&mut self) -> &mut Node {
        &mut self.node
    }

    fn on_event(&mut self, id: RoomId, event: Event) {
        let line = match event {
            Event::Entered => "entered".into(),
            Event::Ended { reason, .. } => format!("ended: {reason}"),
            Event::Submitted(s) => {
                let net = self.node.network_mut(&id).unwrap();
                match &s.payload().body {
                    Body::Call { .. } => net.refuse(s, "no calls here"),
                    _ => net.accept(s),
                }
                return;
            }
            Event::Block { block, author, mine } => {
                let p = &block.payload;
                let Body::Msg { nonce, ct } = &p.body else { panic!() };
                let net = self.node.network(&id).unwrap();
                let plain = net.decrypt(p.epoch, nonce, ct, b"").unwrap();
                let who = if mine { "me".into() } else { author };
                format!("{who}: {}", String::from_utf8_lossy(&plain))
            }
            Event::Refused { reason, .. } => format!("refused: {reason}"),
            Event::Joined(m) => format!("+{}", m.name),
            Event::Left { name, .. } => format!("-{name}"),
            Event::Unlinked(pk) => {
                // Last words about someone must arrive before they're gone.
                let msg = WireMsg::CallPresence {
                    room_id: id,
                    call_id: [0; 16],
                    member: pk,
                    joined: false,
                };
                self.node.network(&id).unwrap().send_all(msg);
                "unlinked".into()
            }
            Event::KeyChanged { epoch } => format!("key {epoch}"),
            _ => return,
        };
        self.seen.push(line);
    }

    fn on_message(&mut self, id: RoomId, _: PeerKind, msg: WireMsg) -> Option<()> {
        if let WireMsg::CallPresence { member, .. } = msg {
            let name = self.node.network(&id).unwrap().name_of(&member);
            self.seen.push(format!("about {}", name.unwrap_or("nobody".into())));
        }
        None
    }

    async fn work(_: &Shared<Self>, _: RoomId, _: PeerKind, (): ()) {}
}

async fn node() -> Shared<Notebook> {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap().to_string();
    let node = Node::new(Arc::new(Transport::tcp(addr)));
    let shared = Arc::new(Mutex::new(Notebook { node, seen: Vec::new() }));
    cxn::engine::start(&shared, Some(tcp), None);
    shared
}

fn host(shared: &Shared<Notebook>, mode: KillMode) -> RoomId {
    let mut n = lock(shared);
    let addr = n.node.transport().advertised();
    let me = Arc::new(Identity::generate("host"));
    n.node.create(me, RoomConfig::new("net", mode, 5), false, addr).unwrap()
}

async fn enter(at: &Shared<Notebook>, id: &RoomId, name: &str) -> Shared<Notebook> {
    let code = lock(at).node.make_invite(id, None, None).unwrap();
    let new = node().await;
    let me = Arc::new(Identity::generate(name));
    cxn::engine::join(&new, me, Invite::decode(&code).unwrap(), None, || ()).await.unwrap();
    new
}

fn say(shared: &Shared<Notebook>, id: &RoomId, kind: Kind, text: &str) {
    let mut n = lock(shared);
    let net = n.node.network_mut(id).unwrap();
    let (nonce, ct) = net.encrypt(text.as_bytes(), b"").unwrap();
    let body = match kind {
        Kind::Call => Body::Call { call_id: [1; 16], nonce, ct },
        _ => Body::Msg { nonce, ct },
    };
    net.post(kind, body).unwrap();
    pump(&mut *n);
}

/// Wait until `shared` has seen `line`; returns everything it saw.
async fn sees(shared: &Shared<Notebook>, line: &str) -> Vec<String> {
    for _ in 0..500 {
        let seen = lock(shared).seen.clone();
        if seen.iter().any(|l| l == line) {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never saw {line:?}, only {:?}", lock(shared).seen);
}

fn end(shared: &Shared<Notebook>, id: &RoomId) {
    let mut n = lock(shared);
    n.node.end(id, "ended by you", true);
    pump(&mut *n);
}

#[tokio::test]
async fn everyone_sees_one_order_and_the_end() {
    let a = node().await;
    let id = host(&a, KillMode::HostOnly);
    let b = enter(&a, &id, "bob").await;
    say(&a, &id, Kind::Message, "one");
    sees(&b, "host: one").await;
    say(&b, &id, Kind::Message, "two");
    // Refused by the program, not by the network.
    say(&b, &id, Kind::Call, "ring");
    assert_eq!(sees(&a, "bob: two").await, ["+bob", "me: one", "bob: two"]);
    let seen = sees(&b, "refused: no calls here").await;
    assert_eq!(seen, ["entered", "host: one", "me: two", "refused: no calls here"]);

    end(&a, &id);
    assert_eq!(lock(&a).seen.last().unwrap(), "ended: ended by you");
    sees(&b, "ended: host nuked the room").await;
    assert!(lock(&b).node.network(&id).is_none(), "nothing is left of it");
}

#[tokio::test]
async fn last_words_arrive_before_the_member_is_gone() {
    let a = node().await;
    let id = host(&a, KillMode::HostOnly);
    let b = enter(&a, &id, "bob").await;
    let c = enter(&a, &id, "carol").await;
    end(&b, &id);
    let seen = sees(&c, "key 1").await;
    assert_eq!(seen, ["entered", "about bob", "-bob", "key 1"]);
    assert_eq!(sees(&a, "key 1").await, ["+bob", "+carol", "unlinked", "-bob", "key 1"]);
    // The new key works for who's left.
    say(&c, &id, Kind::Message, "still here");
    sees(&a, "carol: still here").await;
}

#[tokio::test]
async fn one_member_leaving_ends_it_for_all_if_so_agreed() {
    let a = node().await;
    let id = host(&a, KillMode::AnyMember);
    let b = enter(&a, &id, "bob").await;
    let c = enter(&a, &id, "carol").await;
    end(&b, &id);
    sees(&a, "ended: bob dropped (left)").await;
    sees(&c, "ended: host nuked the room").await;
}
