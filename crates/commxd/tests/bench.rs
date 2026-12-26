//! How fast it is, with real daemons on this machine:
//! `cargo test --release -p commxd --test bench -- --ignored --nocapture`
#![cfg(unix)]

mod common;
use common::Node;
use serde_json::json;
use std::time::Instant;

const MEMBERS: usize = 50;

#[test]
#[ignore = "takes a while; run it by hand"]
fn join_fan_out_and_file_speed() {
    let mut host = Node::spawn("bench-h");
    host.alias("host");
    let (room, first) = host.room("bench", "HostOnly", 60, false);
    let mut members: Vec<Node> = (0..MEMBERS).map(|i| Node::spawn(&format!("bench-{i}"))).collect();

    let mut code = first;
    let t = Instant::now();
    for (i, m) in members.iter_mut().enumerate() {
        m.alias(&format!("m{i}"));
        m.join(&code);
        code = host.invite(&room);
    }
    println!("join:        {:.1} ms each", t.elapsed().as_secs_f64() * 1e3 / MEMBERS as f64);

    let t = Instant::now();
    // One at a time: the rate limit is for members, but the clock is for all.
    for i in 0..20 {
        let text = format!("message {i}");
        host.send(&room, &text);
        members.iter().for_each(|m| m.expect_msg("host", &text));
    }
    println!(
        "message:     {:.1} ms until all {MEMBERS} have it",
        t.elapsed().as_secs_f64() * 1e3 / 20.0
    );

    let mb = 32;
    let path = host.dir.join("big.bin");
    std::fs::write(&path, vec![7u8; mb << 20]).unwrap();
    members.drain(5..).for_each(drop);
    let t = Instant::now();
    host.req(json!({"op": "send_file", "room_id": room, "path": path}));
    members.iter().for_each(|m| {
        m.expect("the file", 120, |v| {
            v["ev"] == "line" && v["line"]["text"].as_str().is_some_and(|t| t.contains("/save"))
        });
    });
    let secs = t.elapsed().as_secs_f64();
    println!("file:        {:.0} MB/s to each of 5 members", mb as f64 / secs);
}
