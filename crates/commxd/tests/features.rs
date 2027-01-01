//! Room controls, message actions, reconnecting and the rest, end to end.
#![cfg(unix)]

mod common;
use common::*;

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn kick_ban_and_lock() {
    let [mut a, mut b, mut c] = people("kick");
    let (room, code) = a.room("r", "AnyMember", 15, false);
    b.join(&code);
    let code = a.invite(&room);
    c.join(&code);

    b.req(json!({"op": "kick", "room_id": room, "name": "carol"}));
    b.expect_error("only the room host");
    a.req(json!({"op": "kick", "room_id": room, "name": "carol", "ban": true}));
    assert!(c.expect_nuked(&room, 5).contains("banned"));
    // The room lives on, even with an any-member kill switch, on a new key.
    b.expect_system("room key rotated");
    b.send(&room, "just us");
    a.expect_msg("bob", "just us");

    let code = a.invite(&room);
    assert!(join_err(&mut c, &code, None).contains("doesn't want you"));
    a.req(json!({"op": "lock", "room_id": room, "locked": true}));
    a.expect_system("no more joins");
    let mut d = Node::spawn("kick-d");
    d.alias("dave");
    assert!(join_err(&mut d, &code, None).contains("locked"));
    a.req(json!({"op": "lock", "room_id": room, "locked": false}));
    a.expect_system("open again");
    d.join(&code);
}

#[test]
fn the_host_can_let_people_in_by_hand() {
    let [mut a, mut b, mut c] = people("appr");
    let (room, code) = a.room_opts("HostOnly", 15, json!({"approve": true}));
    b.req(json!({"op": "join", "code": code}));
    b.expect("waiting", 5, |v| v["ev"] == "ok" && v["msg"].as_str().unwrap().contains("waiting"));
    a.expect("request", 5, |v| v["ev"] == "join_request" && v["name"] == "bob");
    a.req(json!({"op": "approve", "room_id": room, "name": "bob", "allow": true}));
    b.expect("in", 5, |v| v["ev"] == "ok" && v["msg"].as_str().unwrap().starts_with("joined"));

    let code = a.invite(&room);
    c.req(json!({"op": "join", "code": code}));
    a.expect("request", 5, |v| v["ev"] == "join_request" && v["name"] == "carol");
    a.req(json!({"op": "approve", "room_id": room, "name": "carol", "allow": false}));
    c.expect_error("didn't let you in");
}

#[test]
fn invites_for_several_people() {
    let [mut a, mut b, mut c, mut d] = people("uses");
    let (room, _) = a.room("r", "HostOnly", 15, false);
    a.req(json!({"op": "invite", "room_id": room, "uses": 2, "ttl_secs": 60}));
    let v = a.expect("invite", 5, |v| v["ev"] == "invite_code");
    let code = v["code"].as_str().unwrap();
    b.join(code);
    c.join(code);
    assert!(join_err(&mut d, code, None).contains("used or expired"));
    a.req(json!({"op": "invite", "room_id": room, "ttl_secs": 99999999}));
    a.expect_error("7 days");
}

#[test]
fn replies_reactions_edits_and_deletes() {
    let [mut a, mut b] = people("acts");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    a.send(&room, "lunch?\nat noon");
    let id = b.line_id("lunch?\nat noon");
    b.req(json!({"op": "send", "room_id": room, "text": "sure", "reply_to": id}));
    let v = a.expect("reply", 5, |v| v["ev"] == "line" && v["line"]["text"] == "sure");
    assert_eq!(v["line"]["reply"], "alice: lunch?…");
    let sure = v["line"]["id"].as_u64().unwrap();

    b.req(json!({"op": "react", "room_id": room, "id": id, "emoji": "👍"}));
    a.req(json!({"op": "react", "room_id": room, "id": id, "emoji": "👍"}));
    let two = |v: &Value| v["ev"] == "line_changed" && v["line"]["reactions"] == json!(["👍 2"]);
    a.expect("both reactions", 5, two);
    b.expect("both reactions", 5, two);

    b.req(json!({"op": "edit", "room_id": room, "id": id, "text": "hijack"}));
    b.expect_error("isn't your message");
    a.req(json!({"op": "edit", "room_id": room, "id": id, "text": "dinner?"}));
    b.expect("edit", 5, |v| {
        v["ev"] == "line_changed" && v["line"]["text"] == "dinner?" && v["line"]["edited"] == true
    });
    b.req(json!({"op": "delete", "room_id": room, "id": sure}));
    a.expect("delete", 5, |v| v["ev"] == "line_gone" && v["id"] == sure);
    assert!(!a.history(&room).iter().any(|l| l["text"] == "sure"));

    // Bob wrote last after seeing everything up to his own delete.
    a.req(json!({"op": "who", "room_id": room}));
    let v = a.expect("who", 5, |v| v["ev"] == "who");
    let bob = v["list"].as_array().unwrap().iter().find(|m| m["name"] == "bob").unwrap().clone();
    assert_eq!(bob["state"], "connected");
    assert!(bob["seen"].as_u64().unwrap() >= sure);
}

#[test]
fn messages_vanish_and_rooms_end_on_time() {
    let [mut a, mut b] = people("ttl");
    let (room, code) = a.room_opts("HostOnly", 15, json!({"ttl_secs": 60, "max_age_secs": 6}));
    b.join(&code);
    b.req(json!({"op": "send", "room_id": room, "text": "psst", "ttl_secs": 1}));
    let id = a.line_id("psst");
    a.expect("gone", 5, |v| v["ev"] == "line_gone" && v["id"] == id);
    b.expect("gone", 5, |v| v["ev"] == "line_gone" && v["id"] == id);
    a.send(&room, "stays for now");
    b.expect("room timer applies", 5, |v| v["ev"] == "line" && v["line"]["ttl_secs"] == 60);
    assert!(a.expect_nuked(&room, 10).contains("time is up"));
    b.expect_nuked(&room, 5);
}

#[test]
fn announcement_rooms_are_read_only_for_members() {
    let [mut a, mut b] = people("ann");
    let (room, code) = a.room_opts("HostOnly", 15, json!({"announce_only": true}));
    b.join(&code);
    b.send(&room, "me too");
    b.expect_error("only the host can write");
    // Without the client's own check, the host refuses.
    b.req(json!({"op": "debug_submit", "room_id": room, "kind": "msg", "size": 5}));
    b.expect_system("only the host can write");
    a.send(&room, "hear ye");
    b.expect_msg("alice", "hear ye");
}

#[test]
fn both_sides_see_the_same_safety_number() {
    let [mut a, mut b] = people("safe");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    let ask = |n: &mut Node, who: &str, confirm: bool| {
        n.req(json!({"op": "verify", "room_id": room, "name": who, "confirm": confirm}));
        n.expect("number", 5, |v| v["ev"] == "verify")
    };
    let (x, y) = (ask(&mut a, "bob", false), ask(&mut b, "alice", false));
    assert_eq!(x["number"], y["number"]);
    assert_eq!(x["verified"], false);
    assert_eq!(ask(&mut a, "bob", true)["verified"], true);
}

#[test]
fn late_joiners_can_join_a_running_call() {
    let [mut a, mut b, mut c] = people("late");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    b.req(json!({"op": "call", "room_id": room}));
    a.expect_system("started a call");
    let code = a.invite(&room);
    c.join(&code);
    c.expect_system("a call is running");
    c.req(json!({"op": "call", "room_id": room}));
    b.expect_system("carol joined the call");
    b.expect("roster", 5, |v| {
        v["ev"] == "call" && v["call"]["participants"].as_array().is_some_and(|p| p.len() == 2)
    });
    // Whoever asks how things are hears of it too, and who's in it.
    for (n, joined) in [(&mut a, false), (&mut c, true)] {
        n.req(json!({"op": "status"}));
        let v = n.expect("status", 5, |v| v["ev"] == "status");
        let call = &v["rooms"][0]["call"];
        assert_eq!(call["joined"], joined, "{v}");
        assert_eq!(call["participants"].as_array().unwrap().len(), 2);
    }
    // Voice opens with the key the host handed over.
    b.req(json!({"op": "voice_out", "room_id": room, "opus": "c0ffee"}));
    c.expect("bob's voice", 5, |v| {
        v["ev"] == "voice_in" && v["opus"] == "c0ffee" && v["from"] == "bob"
    });
    c.req(json!({"op": "voice_out", "room_id": room, "opus": "beef"}));
    b.expect("carol's voice", 5, |v| v["ev"] == "voice_in" && v["opus"] == "beef");
}

#[test]
fn aliases_change_passphrase_and_get_deleted() {
    let mut n = Node::spawn("alias");
    let files = |n: &Node| std::fs::read_dir(n.dir.join("aliases")).unwrap().count();
    n.req(
        json!({"op": "alias_new", "name": "ghost", "ephemeral": false, "passphrase": "first pass"}),
    );
    n.expect("alias", 30, |v| v["ev"] == "ok");
    n.req(json!({"op": "alias_passphrase", "name": "ghost", "old": "nope nope", "new": "second pass"}));
    n.expect("wrong old one", 30, |v| v["ev"] == "error");
    n.req(json!({"op": "alias_passphrase", "name": "ghost", "old": "first pass", "new": "second pass"}));
    n.expect("changed", 30, |v| v["ev"] == "ok");
    assert_eq!(files(&n), 1);
    n.req(json!({"op": "alias_delete", "name": "ghost", "passphrase": "second pass"}));
    n.expect("deleted", 30, |v| v["ev"] == "ok");
    assert_eq!(files(&n), 0);
    n.req(json!({"op": "status"}));
    assert!(n.expect("status", 5, |v| v["ev"] == "status" && v["alias"].is_null()).is_object());
}

#[test]
fn photos_lose_their_metadata_on_the_way_out() {
    let [mut a, mut b] = people("photo");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    let chunk = |k: &str, d: &[u8]| {
        [&(d.len() as u32).to_be_bytes()[..], k.as_bytes(), d, &[0; 4]].concat()
    };
    let png = [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        chunk("IHDR", b"header"),
        chunk("eXIf", b"52.37N 4.89E"),
        chunk("IDAT", b"pixels"),
        chunk("IEND", b""),
    ]
    .concat();
    // From a member: also covers waiting for the announcement (no "#0").
    let path = b.dir.join("cat.png");
    std::fs::write(&path, png).unwrap();
    b.req(json!({"op": "send_file", "room_id": room, "path": path.to_str().unwrap()}));
    b.expect_system("removed hidden photo data");
    b.expect_system("#1 sent");
    a.expect_system("ready");
    let out = a.dir.join("saved.png");
    a.req(json!({"op": "save_file", "room_id": room, "no": 1, "dest": out.to_str().unwrap()}));
    a.expect("saved", 5, |v| v["ev"] == "ok");
    let got = std::fs::read(out).unwrap();
    let has = |s: &[u8]| got.windows(s.len()).any(|w| w == s);
    assert!(has(b"pixels") && !has(b"52.37N"));
}

#[test]
fn doctor_reports() {
    let [mut a] = people("doc");
    a.req(json!({"op": "doctor"}));
    let v = a.expect("doctor", 10, |v| v["ev"] == "doctor");
    let checks = v["checks"].as_array().unwrap();
    assert!(checks.len() >= 5);
    assert_eq!(checks[0][0], true, "{checks:?}");
}

/// A cable that can be pulled: forwards TCP until told to stop.
struct Cable {
    addr: String,
    to: Arc<Mutex<String>>,
    up: Arc<AtomicBool>,
    live: Arc<Mutex<Vec<TcpStream>>>,
}

impl Cable {
    fn new() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let c = Cable {
            addr,
            to: Default::default(),
            up: Arc::new(AtomicBool::new(true)),
            live: Default::default(),
        };
        let (to, up, live) = (c.to.clone(), c.up.clone(), c.live.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let s = s.unwrap();
                if !up.load(Ordering::SeqCst) {
                    continue;
                }
                let t = TcpStream::connect(&*to.lock().unwrap()).unwrap();
                live.lock().unwrap().extend([s.try_clone().unwrap(), t.try_clone().unwrap()]);
                for (mut r, mut w) in [(s.try_clone().unwrap(), t.try_clone().unwrap()), (t, s)] {
                    std::thread::spawn(move || {
                        let mut buf = [0; 4096];
                        while let Ok(n @ 1..) = r.read(&mut buf) {
                            if w.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = w.shutdown(std::net::Shutdown::Both);
                    });
                }
            }
        });
        c
    }

    fn pull(&self) {
        self.up.store(false, Ordering::SeqCst);
        for s in self.live.lock().unwrap().drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    fn plug(&self) {
        self.up.store(true, Ordering::SeqCst);
    }
}

/// A host whose invites lead through the cable, and a member behind it.
fn wired(tag: &str, opts: Value) -> (Cable, Node, Node, String) {
    let cable = Cable::new();
    let dir = std::env::temp_dir().join(format!("cx-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // The real port is only known once it listens, so pick one. Another test
    // may take it before the daemon does: try again then.
    let mut a = (0..10)
        .find_map(|_| {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let at = format!("127.0.0.1:{port}");
            *cable.to.lock().unwrap() = at.clone();
            Node::try_spawn_at(dir.clone(), &at, &["--no-udp", "--advertise", &cable.addr])
        })
        .expect("no free port");
    a.alias("alice");
    let mut b = Node::spawn(&format!("{tag}-b"));
    b.alias("bob");
    let (room, code) = a.room_opts("AnyMember", 6, opts);
    b.join(&code);
    (cable, a, b, room)
}

#[test]
fn a_member_comes_back_and_misses_nothing() {
    let (cable, mut a, mut b, room) = wired("back", json!({"resume": true}));
    a.send(&room, "before");
    b.expect_msg("alice", "before");
    cable.pull();
    a.expect_system("bob lost the connection");
    b.expect_system("connection lost");
    b.send(&room, "too early");
    b.expect_error("reconnecting");
    for i in 0..5 {
        a.send(&room, &format!("while away {i}"));
    }
    cable.plug();
    b.expect_system("back in the room");
    for i in 0..5 {
        b.expect_msg("alice", &format!("while away {i}"));
    }
    a.expect_system("bob is back");
    b.send(&room, "caught up");
    a.expect_msg("bob", "caught up");
    // Again, right away: nothing was used up.
    cable.pull();
    b.expect_system("connection lost");
    cable.plug();
    b.expect_system("back in the room");
}

#[test]
fn not_coming_back_in_time_is_still_a_drop() {
    let (cable, a, b, room) = wired("late2", json!({"resume": true}));
    cable.pull();
    assert!(a.expect_nuked(&room, 12).contains("didn't come back"));
    assert!(b.expect_nuked(&room, 12).contains("timed out"));
}

#[test]
fn without_the_option_a_broken_connection_ends_it_at_once() {
    let (cable, a, b, room) = wired("strict", json!({}));
    cable.pull();
    assert!(a.expect_nuked(&room, 3).contains("connection lost"));
    b.expect_nuked(&room, 3);
}

#[test]
fn a_long_history_arrives_in_pages() {
    let [mut a] = people("pages");
    let (room, _) = a.room("r", "HostOnly", 15, false);
    let text = "\"".repeat(8000);
    for _ in 0..120 {
        a.send(&room, &text);
    }
    std::thread::sleep(Duration::from_millis(500));
    a.req(json!({"op": "history", "room_id": room}));
    let (mut pages, mut lines) = (0, 0);
    while lines < 121 {
        let v = a.expect("page", 5, |v| v["ev"] == "history");
        assert_eq!(v["offset"], lines);
        assert!(v.to_string().len() < 1 << 20);
        lines += v["lines"].as_array().unwrap().len();
        pages += 1;
    }
    assert!(pages > 1);
}
