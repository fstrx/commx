//! Members (and strangers) that don't play by the rules. Debug builds have
//! requests that skip a client's own checks; these tests use them.
#![cfg(unix)]

mod common;
use common::*;

use serde_json::json;
use std::io::Read;
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Where a node listens, from its status line.
fn addr(n: &mut Node) -> String {
    n.req(json!({"op": "status"}));
    let v = n.expect("status", 5, |v| v["ev"] == "status");
    v["listen"].as_str().unwrap().trim_start_matches("tcp ").to_string()
}

#[test]
fn an_oversized_message_hurts_nobody() {
    let [mut a, mut b, mut c] = people("big");
    let (room, code) = a.room("r", "AnyMember", 15, false);
    b.join(&code);
    let code = a.invite(&room);
    c.join(&code);
    // Fits a frame as a submission; as a block it wouldn't.
    for size in [9_000, 65_000, 65_150, 70_000] {
        c.req(json!({"op": "debug_submit", "room_id": room, "kind": "msg", "size": size}));
    }
    c.expect_system("wasn't accepted: too large");
    c.send(&room, "still a member");
    a.expect_msg("carol", "still a member");
    b.expect_msg("carol", "still a member");
}

#[test]
fn call_presence_spam_cannot_wipe_history() {
    let [mut a, mut b] = people("pres");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    for i in 0..20 {
        a.send(&room, &format!("keep {i}"));
    }
    a.expect_msg("alice", "keep 19");
    a.req(json!({"op": "call", "room_id": room}));
    b.expect_system("started a call");
    for _ in 0..200 {
        b.req(json!({"op": "call", "room_id": room}));
        b.req(json!({"op": "hangup", "room_id": room}));
    }
    b.send(&room, "done");
    a.expect_msg("bob", "done");
    let lines = a.history(&room);
    let kept = lines.iter().filter(|l| l["text"].as_str().unwrap().starts_with("keep")).count();
    assert_eq!(kept, 20);
    assert!(lines.len() < 60, "{} lines", lines.len());
}

#[test]
fn a_running_call_cannot_be_replaced() {
    let [mut a, mut b] = people("callrep");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    a.req(json!({"op": "call", "room_id": room}));
    b.expect_system("started a call");
    b.req(json!({"op": "debug_submit", "room_id": room, "kind": "call", "size": 7}));
    b.expect_system("already running");
    a.req(json!({"op": "call", "room_id": room}));
    a.expect_error("already in the call");
}

#[test]
fn an_old_message_is_not_taken_twice() {
    let [mut a, mut b] = people("replay");
    let (room, code) = a.room("r", "HostOnly", 15, false);
    b.join(&code);
    b.send(&room, "yes");
    a.expect_msg("bob", "yes");
    b.expect_msg("bob", "yes");
    b.req(json!({"op": "debug_submit", "room_id": room, "kind": "replay", "size": 0}));
    b.expect_system("wasn't accepted");
    let yes = a.history(&room).iter().filter(|l| l["text"] == "yes").count();
    assert_eq!(yes, 1);
}

#[test]
fn nuke_does_not_wait_for_a_stuck_join() {
    // A host that accepts and never answers.
    let quiet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let [mut a, mut b] = people("panic");
    let (_, code) = a.room("r", "HostOnly", 15, false);
    let mut inv = commx_core::invite::Invite::decode(&code).unwrap();
    inv.addr = quiet.local_addr().unwrap().to_string();
    let (mine, _) = b.room("mine", "HostOnly", 15, false);
    b.req(json!({"op": "join", "code": inv.encode()}));
    std::thread::sleep(Duration::from_millis(200));
    let t = Instant::now();
    b.req(json!({"op": "nuke", "room_id": null}));
    b.expect_nuked(&mine, 5);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
}

#[test]
fn silent_connections_do_not_keep_friends_out() {
    let [mut a, mut b] = people("idle");
    let (_, code) = a.room("r", "HostOnly", 15, false);
    let at = addr(&mut a);
    let mut idle: Vec<TcpStream> = (0..200).map(|_| TcpStream::connect(&at).unwrap()).collect();
    b.join(&code);
    // And they're shown out soon, not after the handshake timeout.
    let t = Instant::now();
    let last = idle.last_mut().unwrap();
    last.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    assert_eq!(last.read(&mut [0; 1]).unwrap_or(0), 0);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
}

#[test]
fn a_second_daemon_on_the_same_folder_refuses_to_start() {
    let [mut a] = people("twice");
    let sock = a.dir.join("other.sock");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_commxd"))
        .args(["--data-dir", a.dir.to_str().unwrap(), "--socket", sock.to_str().unwrap()])
        .args(["--listen", "127.0.0.1:0", "--no-keep-awake"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already using"));
    assert_alive(&mut a);
}

#[test]
fn a_failed_join_does_not_use_up_the_invite() {
    let [mut a, mut b] = people("again");
    let mut c = Node::spawn("again-c");
    c.alias("Alice");
    let (_, code) = a.room("r", "HostOnly", 15, false);
    assert!(join_err(&mut c, &code, None).contains("taken"));
    // The same friend, or here another, can still use it.
    b.join(&code);
}

#[test]
fn names_with_invisible_or_mixed_letters_are_refused() {
    let mut n = Node::spawn("names");
    for bad in ["ali\u{3164}ce", "\u{0430}lice", "a b", "x\u{E0061}y", "al#ice"] {
        n.req(json!({"op": "alias_new", "name": bad, "ephemeral": true, "passphrase": null}));
        n.expect_error("an alias is");
    }
    n.alias("мария");
}

#[test]
fn a_flooder_is_told_and_the_room_survives() {
    let [mut a, mut b] = people("flood");
    let (room, code) = a.room("r", "AnyMember", 15, false);
    b.join(&code);
    for i in 0..60 {
        b.send(&room, &format!("spam {i}"));
    }
    b.expect_system("sending too fast");
    std::thread::sleep(Duration::from_millis(1500));
    b.send(&room, "sorry");
    a.expect_msg("bob", "sorry");
}
