//! `commx` starts the daemon when there's none, and it goes when it isn't
//! needed.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("cs-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        Self(d)
    }

    fn sock(&self) -> PathBuf {
        self.0.join("commxd.sock")
    }

    fn up(&self) -> bool {
        UnixStream::connect(self.sock()).is_ok()
    }

    fn commx(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_commx"))
            .arg("--data-dir")
            .arg(&self.0)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn soon(mut what: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if what() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Cargo builds it only along with its own tests.
fn commxd() -> Option<PathBuf> {
    let it = Path::new(env!("CARGO_BIN_EXE_commx")).with_file_name("commxd");
    if !it.exists() {
        eprintln!("skipped: no commxd (cargo build -p commxd)");
    }
    it.exists().then_some(it)
}

#[test]
fn it_does_not_guess_who_may_see_our_address() {
    let d = Dir::new("ask");
    let o = d.commx(&[]);
    assert!(!o.status.success() && err(&o).contains("--tor, or --direct"), "{}", err(&o));
    for cmd in [&["status"][..], &["nuke"], &["tail"], &["send", "a", "b"], &["--direct", "status"]]
    {
        let o = d.commx(cmd);
        assert!(!o.status.success() && err(&o).contains("no commxd at"), "{}", err(&o));
    }
    assert!(!d.up());
}

#[test]
fn a_daemon_goes_when_nobody_needs_it() {
    let Some(commxd) = commxd() else { return };
    let d = Dir::new("goes");
    let mut child = Command::new(commxd)
        .args(["--while-needed", "--no-keep-awake", "--listen", "127.0.0.1:0", "--data-dir"])
        .arg(&d.0)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(soon(|| d.up()));
    // Nobody reads what it says any more, which mustn't matter.
    drop(child.stderr.take());
    let mut s = UnixStream::connect(d.sock()).unwrap();
    let mut lines = BufReader::new(s.try_clone().unwrap()).lines();
    let mut until = |ask: &str, want: &str| {
        writeln!(s, "{ask}").unwrap();
        lines.by_ref().map(|l| l.unwrap()).find(|l| l.contains(want)).unwrap()
    };
    until(r#"{"op":"alias_new","name":"bob","ephemeral":true}"#, "bob");
    until(
        r#"{"op":"room_new","name":"den","kill_mode":"HostOnly","grace_secs":15,"dm":false}"#,
        "den",
    );
    drop((lines, s));
    // There's a room, so it stays.
    std::thread::sleep(Duration::from_secs(4));
    assert!(child.try_wait().unwrap().is_none());
    assert!(String::from_utf8_lossy(&d.commx(&["status"]).stdout).contains("#den"));
    // It isn't what was asked for, so nothing happens there.
    let o = d.commx(&["--tor", "status"]);
    assert!(err(&o).contains("not over Tor"), "{}", err(&o));
    assert!(d.commx(&["nuke"]).status.success());
    assert!(soon(|| child.try_wait().unwrap().is_some()), "it's still there");
    assert!(!d.up());
}
