//! The browser member client, run natively against a real in-process commxd
//! host over TCP (the same bytes the browser carries over its WebSocket).

use commx_core::secmem::ZLines;
use commx_web::Member;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

struct Host {
    tx: mpsc::UnboundedSender<String>,
    rx: mpsc::UnboundedReceiver<Value>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

impl Host {
    async fn start(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cx-web-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (clients_tx, clients_rx) = mpsc::unbounded_channel();
        let (ui, daemon) = tokio::io::duplex(1 << 20);
        let (dr, dw) = tokio::io::split(daemon);
        clients_tx.send((Box::new(dr) as commxd::Reader, Box::new(dw) as commxd::Writer)).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let cfg = commxd::Config {
            data_dir: dir,
            listen: "127.0.0.1:0".into(),
            no_udp: true,
            ..Default::default()
        };
        tokio::spawn(async move {
            let _keep = clients_tx;
            let _ = commxd::run(cfg, commxd::Control::InProcess(clients_rx), async {
                let _ = stop_rx.await;
            })
            .await;
        });
        let (ur, mut uw) = tokio::io::split(ui);
        let (tx, mut req_rx) = mpsc::unbounded_channel::<String>();
        tokio::spawn(async move {
            while let Some(mut l) = req_rx.recv().await {
                l.push('\n');
                if uw.write_all(l.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let (ev_tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut lines = ZLines::new(ur, 1 << 22);
            while let Ok(Some(l)) = lines.next_line().await {
                if ev_tx.send(serde_json::from_slice(&l).unwrap()).is_err() {
                    break;
                }
            }
        });
        Host { tx, rx, _stop: stop_tx }
    }

    fn req(&self, v: Value) {
        self.tx.send(v.to_string()).unwrap();
    }

    async fn expect(&mut self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let v = self.rx.recv().await.expect("host gone");
                if pred(&v) {
                    return v;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("host: timed out waiting for {what}"))
    }
}

/// Move bytes between member and host until an event matches `pred`.
async fn pump(
    m: &mut Member,
    sock: &mut TcpStream,
    what: &str,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    pump_for(m, sock, 10, what, pred).await
}

async fn pump_for(
    m: &mut Member,
    sock: &mut TcpStream,
    secs: u64,
    what: &str,
    pred: impl Fn(&Value) -> bool,
) -> Value {
    let mut buf = vec![0u8; 65536];
    tokio::time::timeout(Duration::from_secs(secs), async {
        loop {
            let out = m.take_outgoing();
            if !out.is_empty() {
                sock.write_all(&out).await.unwrap();
            }
            for e in m.take_events() {
                if pred(&e) {
                    return e;
                }
            }
            match tokio::time::timeout(Duration::from_millis(100), sock.read(&mut buf)).await {
                Ok(Ok(0)) => m.on_close(),
                Ok(Ok(n)) => m.on_bytes(&buf[..n]),
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("member: timed out waiting for {what}"))
}

async fn host_with_room(tag: &str, grace: u64) -> (Host, String, String) {
    let mut host = Host::start(tag).await;
    host.req(json!({"op": "alias_new", "name": "alice", "ephemeral": true, "passphrase": null}));
    host.expect("alias", |v| v["ev"] == "status").await;
    host.req(json!({"op": "room_new", "name": "lounge", "kill_mode": "HostOnly", "grace_secs": grace, "dm": false}));
    let inv = host.expect("invite", |v| v["ev"] == "invite_code").await;
    (host, inv["code"].as_str().unwrap().to_string(), inv["room_id"].as_str().unwrap().to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_joins_and_chats_both_ways() {
    let (mut host, code, room) = host_with_room("chat", 15).await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();

    let joined = pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;
    assert_eq!(joined["name"], "lounge");
    assert_eq!(joined["host"], "alice");
    host.expect("webby joined", |v| {
        v["ev"] == "line" && v["line"]["text"].as_str().unwrap().contains("webby joined")
    })
    .await;

    host.req(json!({"op": "send", "room_id": room, "text": "hi from the host"}));
    pump(&mut m, &mut sock, "host message", |e| {
        e["ev"] == "line" && e["text"] == "hi from the host"
    })
    .await;

    m.send_text("hi from the browser", None).unwrap();
    pump(&mut m, &mut sock, "own message echoed", |e| e["ev"] == "line" && e["mine"] == true).await;
    host.expect("browser message", |v| {
        v["ev"] == "line" && v["line"]["text"] == "hi from the browser"
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_stays_alive_by_answering_heartbeats() {
    let (host, code, room) = host_with_room("hb", 3).await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;

    // The member sends nothing on its own; only replies. Well past the 3 s grace:
    let quiet = pump(&mut m, &mut sock, "6 s of quiet", |e| e["ev"] == "nuked");
    assert!(
        tokio::time::timeout(Duration::from_secs(6), quiet).await.is_err(),
        "member was dropped"
    );
    host.req(json!({"op": "send", "room_id": room, "text": "still here?"}));
    pump(&mut m, &mut sock, "message after quiet", |e| {
        e["ev"] == "line" && e["text"] == "still here?"
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_learns_when_host_drops_its_message() {
    let (host, code, room) = host_with_room("drop", 15).await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;

    m.send_text("delivered", None).unwrap();
    pump(&mut m, &mut sock, "own message echoed", |e| e["ev"] == "line" && e["mine"] == true).await;

    host.req(json!({"op": "debug_fault", "scope": "drop", "room_id": room}));
    // Let the fault land before submitting.
    tokio::time::sleep(Duration::from_millis(300)).await;
    m.send_text("swallowed", None).unwrap();
    let warn = pump_for(&mut m, &mut sock, 25, "drop warning", |e| {
        e["ev"] == "line"
            && e["system"] == true
            && e["text"].as_str().unwrap_or("").contains("may have been dropped")
    })
    .await;
    assert!(warn["text"].as_str().unwrap().contains("your message"), "{warn}");
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_honours_host_nuke() {
    let (host, code, room) = host_with_room("nuke", 15).await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;
    host.req(json!({"op": "nuke", "room_id": room}));
    let e = pump(&mut m, &mut sock, "nuked", |e| e["ev"] == "nuked").await;
    assert_eq!(e["reason"], "host nuked the room");
    assert!(m.is_dead());
    assert!(m.send_text("too late", None).is_err());
}

#[test]
fn garbage_from_the_network_ends_the_room_without_panicking() {
    let code = {
        let inv = commx_core::invite::Invite {
            onion_key: None,
            addr: "127.0.0.1:1".into(),
            host: commx_core::identity::Identity::generate("h").public(),
            room_id: [1; 16],
            token: [2; 16],
            password: false,
        };
        inv.encode()
    };
    for junk in [vec![0u8; 3], vec![0xff; 8], vec![0, 0, 0, 5, 1, 2, 3, 4, 5], vec![0, 0, 0, 0]] {
        let mut m = Member::new(&code, "webby", None).unwrap();
        m.on_bytes(&junk);
        m.on_bytes(&[0, 0, 0, 2, 9, 9]);
        let _ = m.take_events();
    }
    assert!(Member::new("not an invite", "webby", None).is_err());
    assert!(Member::new(&code, "two words", None).is_err());
}

async fn pw_room(host: &mut Host, room: &str, pw: &str) -> String {
    host.req(json!({"op": "invite_password", "room_id": room, "password": pw}));
    host.expect("pw invite", |v| v["ev"] == "invite_code" && v["reusable"] == true).await["code"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_joins_with_password_invite() {
    let (mut host, _, room) = host_with_room("pw", 15).await;
    let code = pw_room(&mut host, &room, "open sesame 42").await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    assert!(Member::new(&code, "webby", None).is_err(), "cx2 needs a password");

    let mut bad = Member::new(&code, "webby", Some("open sesame 41")).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    let e = pump(&mut bad, &mut sock, "denied", |e| e["ev"] == "error").await;
    assert!(e["msg"].as_str().unwrap().contains("wrong password"), "{e}");

    for name in ["webby", "webster"] {
        let mut m = Member::new(&code, name, Some("open sesame 42")).unwrap();
        let mut sock = TcpStream::connect(&addr).await.unwrap();
        pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_never_sends_password_proof_to_unproven_host() {
    let (mut host, _, room) = host_with_room("pwm", 15).await;
    let code = pw_room(&mut host, &room, "open sesame 42").await;
    let mut inv = commx_core::invite::Invite::decode(&code).unwrap();
    inv.host = commx_core::identity::Identity::generate("mallory").public();
    let mut m = Member::new(&inv.encode(), "webby", Some("open sesame 42")).unwrap();
    let mut sock = TcpStream::connect(&inv.addr).await.unwrap();
    let e = pump(&mut m, &mut sock, "nuked", |e| e["ev"] == "nuked").await;
    assert!(e["reason"].as_str().unwrap().contains("host failed identity proof"), "{e}");
}

fn noise_bytes(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n + 8);
    let mut x: u64 = 0x9e3779b97f4a7c15;
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

async fn joined_member(tag: &str) -> (Host, Member, TcpStream, String) {
    let (host, code, room) = host_with_room(tag, 15).await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;
    (host, m, sock, room)
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_receives_a_file_and_verifies_it() {
    let (host, mut m, mut sock, room) = joined_member("frecv").await;
    let data = noise_bytes(3 * 32 * 1024 + 1234);
    let src = std::env::temp_dir().join(format!("cx-web-{}-frecv.bin", std::process::id()));
    std::fs::write(&src, &data).unwrap();
    host.req(json!({"op": "send_file", "room_id": room, "path": src.to_str().unwrap()}));
    let e = pump(&mut m, &mut sock, "file ready", |e| {
        e["ev"] == "files" && e["list"][0]["ready"] == true
    })
    .await;
    assert_eq!(e["list"][0]["name"], src.file_name().unwrap().to_str().unwrap());
    assert_eq!(m.file_bytes(1).unwrap(), data);
    assert!(m.file_bytes(2).is_none());
    let _ = std::fs::remove_file(&src);
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_sends_a_file_the_host_can_save() {
    let (mut host, mut m, mut sock, room) = joined_member("fsend").await;
    let data = noise_bytes(5 * 32 * 1024 + 7);
    // A hostile page name is reduced to one safe component.
    m.send_file("../../etc/report.bin", data.clone(), false).unwrap();
    pump(&mut m, &mut sock, "sent", |e| e["ev"] == "line" && e["text"] == "📎 #1 sent").await;
    host.expect("host has it", |v| {
        v["ev"] == "line" && v["line"]["text"].as_str().unwrap().contains("#1 'report.bin' ready")
    })
    .await;
    let out = std::env::temp_dir().join(format!("cx-web-{}-fsend-out", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out).unwrap();
    host.req(json!({"op": "save_file", "room_id": room, "no": 1, "dest": out.to_str().unwrap()}));
    host.expect("saved", |v| v["ev"] == "ok" && v["msg"].as_str().unwrap().starts_with("saved #1"))
        .await;
    assert_eq!(std::fs::read(out.join("report.bin")).unwrap(), data);
    let _ = std::fs::remove_dir_all(&out);
}

/// Unpack `Member::take_voice` output.
fn frames(buf: &[u8]) -> Vec<(String, u64, Vec<u8>)> {
    let (mut v, mut i) = (Vec::new(), 0);
    while i < buf.len() {
        let n = buf[i] as usize;
        let name = String::from_utf8(buf[i + 1..i + 1 + n].to_vec()).unwrap();
        i += 1 + n;
        let seq = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
        let len = u16::from_le_bytes(buf[i + 8..i + 10].try_into().unwrap()) as usize;
        v.push((name, seq, buf[i + 10..i + 10 + len].to_vec()));
        i += 10 + len;
    }
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_starts_a_call_and_talks_both_ways() {
    let (mut host, mut m, mut sock, room) = joined_member("call").await;
    m.start_call().unwrap();
    pump(&mut m, &mut sock, "in the call", |e| e["ev"] == "call" && e["call"]["joined"] == true)
        .await;
    host.expect("call started", |v| {
        v["ev"] == "line" && v["line"]["text"].as_str().unwrap().contains("webby started a call")
    })
    .await;
    host.req(json!({"op": "call", "room_id": room}));
    pump(&mut m, &mut sock, "alice joined", |e| {
        e["ev"] == "call" && e["call"]["participants"].as_array().is_some_and(|p| p.len() == 2)
    })
    .await;

    // Host → browser.
    let frame = |i: u8| [i; 60];
    for i in 0..5u8 {
        host.req(json!({"op": "voice_out", "room_id": room, "opus": hex::encode(frame(i))}));
    }
    let mut got = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut buf = vec![0u8; 65536];
    while got.len() < 5 && std::time::Instant::now() < deadline {
        let out = m.take_outgoing();
        if !out.is_empty() {
            sock.write_all(&out).await.unwrap();
        }
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(100), sock.read(&mut buf)).await
        {
            m.on_bytes(&buf[..n]);
        }
        got.extend(frames(&m.take_voice()));
    }
    assert_eq!(got.len(), 5, "frames from alice");
    for (i, (from, _, opus)) in got.iter().enumerate() {
        assert_eq!(from, "alice");
        assert_eq!(opus, &frame(i as u8));
    }

    // Browser → host.
    for i in 0..3u8 {
        m.send_voice(&frame(200 + i)).unwrap();
        sock.write_all(&m.take(true, 0)).await.unwrap();
    }
    for i in 0..3u8 {
        let want = hex::encode(frame(200 + i));
        host.expect("voice from webby", |v| {
            v["ev"] == "voice_in" && v["from"] == "webby" && v["opus"] == want
        })
        .await;
    }

    // Leaving ends our part; the host sees it.
    m.set_in_call(false).unwrap();
    sock.write_all(&m.take_outgoing()).await.unwrap();
    host.expect("left", |v| {
        v["ev"] == "line" && v["line"]["text"].as_str().unwrap().contains("webby left the call")
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_replies_reacts_and_sees_edits() {
    let (host, mut m, mut sock, room) = joined_member("acts").await;
    host.req(json!({"op": "send", "room_id": room, "text": "lunch?"}));
    let v = pump(&mut m, &mut sock, "line", |e| e["ev"] == "line" && e["text"] == "lunch?").await;
    let id = v["id"].as_u64().unwrap();
    m.send_text("yes", Some(id)).unwrap();
    pump(&mut m, &mut sock, "reply", |e| e["ev"] == "line" && e["reply"] == "alice: lunch?").await;
    m.react(id, "👍").unwrap();
    let v = pump(&mut m, &mut sock, "reaction", |e| e["ev"] == "line_changed").await;
    assert_eq!(v["reactions"], json!(["👍"]));
    host.req(json!({"op": "edit", "room_id": room, "id": id, "text": "dinner?"}));
    pump(&mut m, &mut sock, "edit", |e| e["ev"] == "line_changed" && e["text"] == "dinner?").await;
    host.req(json!({"op": "delete", "room_id": room, "id": id}));
    pump(&mut m, &mut sock, "delete", |e| e["ev"] == "line_gone" && e["id"] == id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn web_member_joins_a_running_call_and_can_be_kicked() {
    let (mut host, code, room) = host_with_room("callkick", 15).await;
    host.req(json!({"op": "call", "room_id": room}));
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    pump(&mut m, &mut sock, "call", |e| e["ev"] == "call" && e["call"]["joined"] == false).await;
    m.set_in_call(true).unwrap();
    m.send_voice(&[7; 40]).unwrap();
    let hears = |v: &Value| v["ev"] == "voice_in" && v["from"] == "webby";
    let heard = async {
        let out = m.take_outgoing();
        sock.write_all(&out).await.unwrap();
        host.expect("voice", hears).await;
    };
    heard.await;
    host.req(json!({"op": "kick", "room_id": room, "name": "webby"}));
    let v = pump(&mut m, &mut sock, "kicked", |e| e["ev"] == "nuked").await;
    assert_eq!(v["reason"], "removed by the host");
}

#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_announcement_doesnt_hold_up_other_files() {
    let (mut host, code, room) = host_with_room("dropped-file", 20).await;
    let addr = commx_core::invite::Invite::decode(&code).unwrap().addr;
    let mut m = Member::new(&code, "webby", None).unwrap();
    let mut sock = TcpStream::connect(&addr).await.unwrap();
    pump(&mut m, &mut sock, "joined", |e| e["ev"] == "joined").await;
    host.req(json!({"op":"debug_fault","scope":"drop","room_id":room}));
    host.expect("armed", |e| e["msg"] == "fault armed").await;
    m.send_file("one.txt", b"one".to_vec(), false).unwrap();
    pump_for(&mut m, &mut sock, 25, "file warning", |e| {
        e["text"].as_str().is_some_and(|s| s.contains("your file never came back"))
    })
    .await;
    assert!(!m.bulk_pending());
    // Neither sent nor queued unless they say so.
    assert!(!m.send_file("cat", b"\0\0\0\x18ftypheic".to_vec(), false).unwrap());
    assert!(!m.bulk_pending());
    assert!(m.send_file("cat", b"\0\0\0\x18ftypheic".to_vec(), true).unwrap());
    assert!(m.bulk_pending());
}
