//! Drives real daemons over their control sockets.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub struct Node {
    pub child: Child,
    pub dir: PathBuf,
    w: UnixStream,
    pub rx: mpsc::Receiver<Value>,
    /// Lines that came before the reply to a join, still to be looked at.
    early: RefCell<VecDeque<Value>>,
}

impl Node {
    pub fn spawn(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cx-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Self::spawn_in(dir)
    }

    pub fn spawn_in(dir: PathBuf) -> Self {
        Self::spawn_with(dir, &[])
    }

    pub fn spawn_with(dir: PathBuf, extra: &[&str]) -> Self {
        Self::spawn_at(dir, "127.0.0.1:0", extra)
    }

    pub fn spawn_at(dir: PathBuf, listen: &str, extra: &[&str]) -> Self {
        Self::try_spawn_at(dir, listen, extra).expect("daemon exited at start")
    }

    /// `None` if the daemon gives up, e.g. because the port is taken.
    pub fn try_spawn_at(dir: PathBuf, listen: &str, extra: &[&str]) -> Option<Self> {
        // What it says is kept until it's up, to tell why if it never is.
        let said = dir.with_extension("err");
        let mut child = Command::new(env!("CARGO_BIN_EXE_commxd"))
            .args(["--data-dir", dir.to_str().unwrap(), "--listen", listen, "--no-keep-awake"])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&said).unwrap())
            .spawn()
            .unwrap();
        let sock = dir.join("commxd.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        let stream = loop {
            if let Ok(s) = UnixStream::connect(&sock) {
                break s;
            }
            if let Some(status) = child.try_wait().unwrap() {
                eprintln!("{status}: {}", std::fs::read_to_string(&said).unwrap());
                let _ = std::fs::remove_file(&said);
                return None;
            }
            assert!(Instant::now() < deadline, "daemon didn't start");
            std::thread::sleep(Duration::from_millis(50));
        };
        let _ = std::fs::remove_file(&said);
        let (tx, rx) = mpsc::channel();
        let r = stream.try_clone().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(r).lines() {
                let Ok(line) = line else { break };
                if tx.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        Some(Node { child, dir, w: stream, rx, early: RefCell::default() })
    }

    pub fn req(&mut self, v: Value) {
        let mut s = v.to_string();
        s.push('\n');
        self.w.write_all(s.as_bytes()).unwrap();
    }

    pub fn expect(&self, what: &str, secs: u64, pred: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let early = self.early.borrow_mut().pop_front();
            match early.map_or_else(|| self.rx.recv_timeout(left), Ok) {
                Ok(v) if pred(&v) => return v,
                Ok(v) if v["ev"] == "error" => panic!("{what}: daemon error {v}"),
                Ok(_) => {}
                Err(_) => panic!("timed out waiting for {what}"),
            }
        }
    }

    pub fn alias(&mut self, name: &str) {
        self.req(json!({"op": "alias_new", "name": name, "ephemeral": true, "passphrase": null}));
        self.expect("alias", 5, |v| v["ev"] == "ok");
    }

    pub fn room(&mut self, name: &str, mode: &str, grace: u64, dm: bool) -> (String, String) {
        self.req(json!({"op": "room_new", "name": name, "kill_mode": mode, "grace_secs": grace, "dm": dm}));
        let v = self.expect("invite", 5, |v| v["ev"] == "invite_code");
        (v["room_id"].as_str().unwrap().into(), v["code"].as_str().unwrap().into())
    }

    pub fn invite(&mut self, room: &str) -> String {
        self.req(json!({"op": "invite", "room_id": room}));
        self.expect("invite", 5, |v| v["ev"] == "invite_code")["code"].as_str().unwrap().into()
    }

    pub fn join(&mut self, code: &str) {
        self.req(json!({"op": "join", "code": code}));
        // What the host sends right after letting us in can overtake the
        // reply. Keep what the room says; status snapshots go stale.
        let before = RefCell::new(VecDeque::new());
        self.expect("join", 10, |v| {
            let done = v["ev"] == "ok" && v["msg"].as_str().unwrap().starts_with("joined");
            if v["ev"] == "line" {
                before.borrow_mut().push_back(v.clone());
            }
            done
        });
        self.early.borrow_mut().append(&mut before.borrow_mut());
    }

    pub fn send(&mut self, room: &str, text: &str) {
        self.req(json!({"op": "send", "room_id": room, "text": text}));
    }

    pub fn expect_msg(&self, from: &str, text: &str) {
        self.expect(&format!("message '{text}' from {from}"), 5, |v| {
            v["ev"] == "line" && v["line"]["from"] == from && v["line"]["text"] == text
        });
    }

    pub fn expect_system(&self, contains: &str) {
        self.expect(&format!("system line '{contains}'"), 10, |v| {
            v["ev"] == "line"
                && v["line"]["system"] == true
                && v["line"]["text"].as_str().unwrap().contains(contains)
        });
    }

    pub fn expect_nuked(&self, room: &str, secs: u64) -> String {
        let v = self.expect(&format!("nuke of {room}"), secs, |v| {
            v["ev"] == "nuked" && v["room_id"] == room
        });
        v["reason"].as_str().unwrap().to_string()
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        unsafe { libc::kill(self.child.id() as i32, libc::SIGCONT) };
        self.kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn pw_invite(n: &mut Node, room: &str, password: &str) -> String {
    n.req(json!({"op": "invite_password", "room_id": room, "password": password}));
    let v = n.expect("password invite", 10, |v| v["ev"] == "invite_code");
    assert_eq!(v["reusable"], true);
    v["code"].as_str().unwrap().into()
}

pub fn join_err(n: &mut Node, code: &str, password: Option<&str>) -> String {
    n.req(json!({"op": "join", "code": code, "password": password}));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match n.rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(v) if v["ev"] == "error" => return v["msg"].as_str().unwrap().to_string(),
            Ok(v) if v["ev"] == "ok" && v["msg"].as_str().unwrap().starts_with("joined") => {
                panic!("join should fail")
            }
            Ok(_) => {}
            Err(_) => panic!("timed out waiting for join error"),
        }
    }
}

pub fn wait_link(n: &mut Node, room: &str, want: &str) {
    let started = Instant::now();
    loop {
        n.req(json!({"op": "status"}));
        let v = n.expect("status", 5, |v| v["ev"] == "status");
        let link = v["rooms"].as_array().unwrap().iter().find(|r| r["room_id"] == room).unwrap()
            ["link"]
            .clone();
        if link == want {
            return;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "link stuck at {link}, wanted {want}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

pub fn voice_both_ways(a: &mut Node, b: &mut Node, room: &str) {
    a.req(json!({"op": "call", "room_id": room}));
    b.expect_system("alice started a call");
    b.req(json!({"op": "call", "room_id": room}));
    a.expect_system("bob joined the call");
    for i in 0..20u8 {
        a.req(json!({"op": "voice_out", "room_id": room, "opus": hex::encode([i; 60])}));
        b.req(json!({"op": "voice_out", "room_id": room, "opus": hex::encode([i ^ 0xff; 60])}));
        // Real clients emit one frame per 20 ms; the media lane drops bursts by design.
        std::thread::sleep(Duration::from_millis(20));
    }
    for i in 0..20u8 {
        b.expect("voice a→b", 5, |v| v["ev"] == "voice_in" && v["opus"] == hex::encode([i; 60]));
        a.expect("voice b→a", 5, |v| {
            v["ev"] == "voice_in" && v["opus"] == hex::encode([i ^ 0xff; 60])
        });
    }
}

pub fn fault(n: &mut Node, scope: &str, room: Option<&str>) {
    n.req(json!({"op": "debug_fault", "scope": scope, "room_id": room}));
}

pub fn assert_alive(n: &mut Node) {
    n.req(json!({"op": "status"}));
    n.expect("daemon still alive", 5, |v| v["ev"] == "status");
    assert!(n.child.try_wait().unwrap().is_none(), "daemon process exited");
}

impl Node {
    /// Fails with a reason instead of an "ok".
    pub fn expect_error(&self, contains: &str) {
        self.expect(&format!("error '{contains}'"), 10, |v| {
            v["ev"] == "error" && v["msg"].as_str().unwrap().contains(contains)
        });
    }

    /// A room with options; returns (room id, invite).
    pub fn room_opts(&mut self, mode: &str, grace: u64, opts: Value) -> (String, String) {
        self.req(json!({"op": "room_new", "name": "r", "kill_mode": mode, "grace_secs": grace,
            "dm": false, "opts": opts}));
        let v = self.expect("invite", 5, |v| v["ev"] == "invite_code");
        (v["room_id"].as_str().unwrap().into(), v["code"].as_str().unwrap().into())
    }

    /// The id everyone uses for a line.
    pub fn line_id(&self, text: &str) -> u64 {
        self.expect(&format!("line '{text}'"), 5, |v| {
            v["ev"] == "line" && v["line"]["text"] == text
        })["line"]["id"]
            .as_u64()
            .unwrap()
    }

    pub fn history(&mut self, room: &str) -> Vec<Value> {
        self.req(json!({"op": "history", "room_id": room}));
        let v = self.expect("history", 5, |v| v["ev"] == "history" && v["offset"] == 0);
        v["lines"].as_array().unwrap().clone()
    }
}

/// `n` nodes named alice, bob, carol, dave.
pub fn people<const N: usize>(tag: &str) -> [Node; N] {
    std::array::from_fn(|i| {
        let mut n = Node::spawn(&format!("{tag}-{i}"));
        n.alias(["alice", "bob", "carol", "dave"][i]);
        n
    })
}
