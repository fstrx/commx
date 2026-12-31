//! The example from CXN.md §1, with the real program: Bob and Alice each run
//! their own node, and the programs on both ends have never heard of cxn.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Someone with a machine of their own, as far as cxn can tell.
struct Person {
    dir: PathBuf,
    name: &'static str,
}

impl Person {
    fn new(test: &str, name: &'static str, start: &[&str]) -> Self {
        // Short: a socket's path may not be long.
        let dir = std::env::temp_dir().join(format!("cxn-{}-{test}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = Self { dir, name };
        p.ok(&[&["start"], start].concat());
        p
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cxn"));
        c.args(args).env("CXN_DIR", &self.dir).env("CXN_NAME", self.name).stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    /// What it prints on stdout.
    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{} {args:?}: {err}", self.name);
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }

    /// What it complains about.
    fn fails(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(!o.status.success(), "{} {args:?} should fail", self.name);
        String::from_utf8(o.stderr).unwrap()
    }

    /// `cxn map`, and the address it prints.
    fn map(&self, target: &str) -> (Running, SocketAddr) {
        self.map_with(&[target])
    }

    fn map_with(&self, args: &[&str]) -> (Running, SocketAddr) {
        let mut child =
            self.cmd(&[&["map"], args].concat()).stdout(Stdio::piped()).spawn().unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        (Running(child), line.split(' ').next().unwrap().parse().unwrap())
    }
}

impl Drop for Person {
    fn drop(&mut self) {
        let _ = self.run(&["stop"]);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

const DIRECT: &[&str] = &["--listen", "127.0.0.1:0"];

/// A website Bob is building.
fn website() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            // Some hang up before we get to them.
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let from = s.peer_addr().unwrap().port();
                let mut first = String::new();
                BufReader::new(s.try_clone().unwrap()).read_line(&mut first).unwrap();
                // `cxn expose` only looks whether anyone answers, and is gone.
                if first.is_empty() {
                    return;
                }
                write!(s, "HTTP/1.0 200 OK\r\n\r\n{from} {first}").unwrap();
                // Not just by dropping it: on Windows, a program that another
                // test starts right now may get a copy, which keeps it open.
                let _ = s.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

/// A game Bob hosts: every player hears back what they said, and the port
/// they seem to have. Also returns what it hears.
fn game() -> (u16, mpsc::Receiver<String>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0; 2000];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let said = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = s.send_to(format!("{} {said}", from.port()).as_bytes(), from);
            let _ = tx.send(said);
        }
    });
    (port, rx)
}

/// Says it until there's an answer: some may get lost.
fn play(at: SocketAddr, say: &str) -> String {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut buf = [0; 2000];
    for _ in 0..20 {
        s.send_to(say.as_bytes(), at).unwrap();
        if let Ok(n) = s.recv(&mut buf) {
            return String::from_utf8(buf[..n].to_vec()).unwrap();
        }
    }
    panic!("no answer from {at}");
}

fn get(at: SocketAddr) -> std::io::Result<String> {
    let mut s = TcpStream::connect(at)?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.write_all(b"GET /hello HTTP/1.0\r\n\r\n")?;
    let mut all = String::new();
    s.read_to_string(&mut all)?;
    Ok(all)
}

fn until(what: &str, f: impl Fn() -> bool) {
    let started = Instant::now();
    while !f() {
        assert!(started.elapsed() < Duration::from_secs(20), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn two_members_without_the_host_in_between() {
    let bob = Person::new("dl", "bob", DIRECT);
    let alice = Person::new("dl", "alice", DIRECT);
    let mika = Person::new("dl", "mika", DIRECT);
    let site = website().to_string();
    let net = bob.ok(&["new", "lounge"]);
    alice.ok(&["join", &net, "--direct"]);
    mika.ok(&["join", &bob.ok(&["invite", "lounge"])]);
    until("alice should see mika", || alice.ok(&["ls"]).contains("mika.lounge"));
    mika.ok(&["expose", &site, "--port", "80"]);

    let (map, at) = alice.map("mika.lounge:80");
    get(at).unwrap();
    assert!(!alice.ok(&["ls"]).contains("direct link"), "mika never agreed");
    mika.ok(&["direct"]);
    // Ask again now, not in half a minute.
    alice.ok(&["direct", "lounge"]);
    until("there should be a direct link", || {
        get(at).unwrap();
        alice.ok(&["ls"]).lines().any(|l| l.contains("mika") && l.contains("direct link"))
    });
    assert!(!bob.ok(&["ls"]).contains("direct link"));
    alice.ok(&["direct", "--off"]);
    assert!(!alice.ok(&["ls"]).contains("direct link"));
    assert!(get(at).unwrap().contains("GET /hello"), "through the host again");
    drop(map);
}

#[test]
fn bob_shows_alice_his_website() {
    let bob = Person::new("ex", "bob", DIRECT);
    let alice = Person::new("ex", "alice", DIRECT);
    let site = website().to_string();

    let invite = bob.ok(&["new", "lounge"]);
    let said = bob.ok(&["expose", &site, "--as", "web", "--port", "8080"]);
    assert!(said.contains("everyone in lounge") && said.contains("bob.lounge:8080"), "{said}");

    let joined = alice.ok(&["join", &invite, "--call", "work"]);
    assert!(joined.contains("bob.work  (host, from the invite)"), "{joined}");
    assert_eq!(alice.ok(&["ls", "bob.work"]), "bob.work:8080  web");

    let (map, at) = alice.map("bob.work:8080");
    assert!(at.ip().is_loopback());
    let page = get(at).unwrap();
    assert!(page.contains("GET /hello"), "{page}");

    // Same number on both screens.
    let number = alice.ok(&["verify", "bob.work"]);
    assert_eq!(number, bob.ok(&["verify", "alice.lounge"]));
    alice.ok(&["verify", "bob.work", "--matches"]);
    assert!(alice.ok(&["ls"]).contains("bob.work  (host, verified)"));

    // Ctrl-C closes the port.
    drop(map);
    until("the port should close", || TcpStream::connect(at).is_err());

    // Programs that have a setting for it.
    let env = alice.ok(&["env"]);
    let proxy = env.rsplit('@').next().unwrap().parse::<SocketAddr>().unwrap();
    let mut s = TcpStream::connect(proxy).unwrap();
    let mut ask = b"\x05\x01\x00\x05\x01\x00\x03\x0cbob.work.cxn".to_vec();
    ask.extend(8080u16.to_be_bytes());
    ask.extend(b"GET /socks HTTP/1.0\r\n\r\n");
    s.write_all(&ask).unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    assert!(String::from_utf8_lossy(&all).contains("GET /socks"));

    // Closed again, and Alice can tell.
    bob.ok(&["unexpose", "8080"]);
    assert_eq!(alice.ok(&["ls", "bob.work"]), "");
    let (_map, at) = alice.map("bob.work:8080");
    assert!(get(at).is_err());

    // The network ends, and the address stops existing. Alice hears why.
    bob.ok(&["leave", "lounge"]);
    until("she should hear about it", || !alice.ok(&["ls"]).contains("work"));
    assert!(alice.fails(&["map", "bob.work:8080"]).contains("not in a network"));
}

#[test]
fn only_for_some() {
    let bob = Person::new("some", "bob", DIRECT);
    let alice = Person::new("some", "alice", DIRECT);
    let mika = Person::new("some", "mika", DIRECT);
    let site = website().to_string();
    alice.ok(&["join", &bob.ok(&["new", "lounge"])]);
    mika.ok(&["join", &bob.ok(&["invite", "lounge"])]);

    let said = bob.ok(&["expose", &site, "--port", "80", "--to", "alice"]);
    assert!(said.contains("alice only"), "{said}");
    assert!(bob.fails(&["expose", &site, "--port", "81", "--to", "nobody"]).contains("no member"));
    assert!(alice.ok(&["ls", "bob.lounge"]).contains("bob.lounge:80"));
    assert_eq!(mika.ok(&["ls", "bob.lounge"]), "");
    let (_a, at) = alice.map("bob.lounge:80");
    assert!(get(at).unwrap().contains("200 OK"));
    let (_m, at) = mika.map("bob.lounge:80");
    assert!(get(at).is_err());

    // Nothing runs there yet, which is better heard now than from Alice.
    let idle = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
    for (port, up) in [(&site, true), (&idle, false)] {
        let o = bob.run(&["expose", port, "--port", "82"]);
        assert!(o.status.success());
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(said.contains("Nothing answers"), !up, "{said}");
        bob.ok(&["unexpose", "82"]);
    }

    // A database draws a warning.
    let o = bob.run(&["expose", "6379"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("Redis"));

    // Once two members have met, a name is more than the host's word.
    mika.ok(&["expose", &site, "--port", "80"]);
    until("alice should know mika", || alice.ok(&["ls"]).contains("mika.lounge"));
    assert!(alice.ok(&["ls"]).contains("mika.lounge  (unconfirmed"));
    alice.ok(&["ls", "mika.lounge"]);

    // Out means out.
    bob.ok(&["remove", "mika.lounge"]);
    until("mika should be out", || mika.ok(&["ls"]).is_empty());
}

#[test]
fn a_node_starts_by_itself_and_only_once() {
    let bob = Person::new("auto", "bob", DIRECT);
    assert!(bob.fails(&["start"]).contains("already running"));
    bob.ok(&["stop"]);
    assert!(bob.fails(&["ls"]).contains("no node is running"));
    // Something it can't do is said here, not in a log nobody reads.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    assert!(bob.fails(&["start", "--listen", &addr]).contains(&addr));
}

#[test]
fn a_game_over_udp() {
    let bob = Person::new("udp", "bob", DIRECT);
    let alice = Person::new("udp", "alice", DIRECT);
    alice.ok(&["join", &bob.ok(&["new", "lounge"])]);
    // Before it's shared, there's a hint.
    let o = alice.cmd(&["map", "bob.lounge:27015", "--udp"]).stderr(Stdio::piped()).spawn();
    let mut o = Running(o.unwrap());
    let mut hint = String::new();
    BufReader::new(o.0.stderr.take().unwrap()).read_line(&mut hint).unwrap();
    assert!(hint.contains("doesn't share UDP port 27015"), "{hint}");
    drop(o);

    let (port, _) = game();
    let port = port.to_string();
    let args = ["expose", &port, "--port", "27015", "--udp", "--life", "250", "--as", "game"];
    let said = bob.ok(&args);
    assert!(said.contains(&format!("UDP 127.0.0.1:{port}")), "{said}");
    assert_eq!(alice.ok(&["ls", "bob.lounge"]), "bob.lounge:27015 (UDP)  game");
    let (_map, at) = alice.map_with(&["bob.lounge:27015", "--udp"]);
    let heard = play(at, "jump");
    let (source, said) = heard.split_once(' ').unwrap();
    assert_eq!(said, "jump");
    assert_eq!(bob.ok(&["who", source, "--udp"]), "alice.lounge");
    bob.fails(&["who", source]);
    // UDP and TCP ports of the same number are two things.
    bob.fails(&["unexpose", "27015"]);
    bob.ok(&["unexpose", "27015", "--udp"]);
    assert_eq!(alice.ok(&["ls", "bob.lounge"]), "");
    let why = bob.fails(&["expose", "1", "--udp", "--life", "77"]);
    assert!(why.contains("one of 50, 100, 250, 1000"), "{why}");
}

/// Another user of this machine gets nothing out of our ports. Needs `sudo`
/// without a password, a user "nobody" and `curl`, as on a CI runner:
/// `cargo test -p cxn-cli -- --ignored another_user`.
#[cfg(unix)]
#[test]
#[ignore]
fn another_user_is_refused() {
    let bob = Person::new("user", "bob", DIRECT);
    let alice = Person::new("user", "alice", DIRECT);
    let site = website().to_string();
    alice.ok(&["join", &bob.ok(&["new", "lounge"])]);
    bob.ok(&["expose", &site, "--port", "80"]);
    let (_map, at) = alice.map("bob.lounge:80");
    let env = alice.ok(&["env"]);
    let with_password = env.split_once('=').unwrap().1.to_string();
    let without = format!("socks5h://{}", with_password.split_once('@').unwrap().1);
    let mapped = format!("http://{at}/hello");
    let named = "http://bob.lounge.cxn/hello".to_string();
    let curl = |sudo: bool, args: &[&str]| {
        let mut c = if sudo {
            let mut c = Command::new("sudo");
            c.args(["-n", "-u", "nobody", "curl"]);
            c
        } else {
            Command::new("curl")
        };
        let o = c.args(["-sS", "-m", "20"]).args(args).output().unwrap();
        String::from_utf8_lossy(&o.stdout).contains("GET /hello")
    };
    for sudo in [false, true] {
        assert_eq!(curl(sudo, &[&mapped]), !sudo, "map, sudo: {sudo}");
        assert_eq!(curl(sudo, &["-x", &without, &named]), !sudo, "socks, sudo: {sudo}");
        assert!(curl(sudo, &["-x", &with_password, &named]), "password, sudo: {sudo}");
    }
    // The same for UDP. TFTP starts by sending the name of a file.
    let (port, heard) = game();
    bob.ok(&["expose", &port.to_string(), "--port", "69", "--udp", "--life", "1000"]);
    let (_map, at) = alice.map_with(&["bob.lounge:69", "--udp"]);
    play(at, "ready");
    while heard.try_recv().is_ok() {}
    for sudo in [false, true] {
        let name = format!("tftp://{at}/sudo-{sudo}");
        curl(sudo, &["-m", "4", &name]);
        let got: Vec<String> = heard.try_iter().collect();
        assert_eq!(got.iter().any(|h| h.contains("sudo-")), !sudo, "sudo: {sudo}, {got:?}");
    }
    // The control socket is just as closed.
    let mut c = Command::new("sudo");
    c.args(["-n", "-u", "nobody", env!("CARGO_BIN_EXE_cxn"), "--dir"]).arg(&alice.dir).arg("ls");
    assert!(!c.output().unwrap().status.success());
}

/// Needs a `tor` binary and internet access:
/// `cargo test -p cxn-cli -- --ignored over_tor`.
#[test]
#[ignore]
fn the_same_over_tor() {
    let bob = Person::new("tor", "bob", &["--tor"]);
    let alice = Person::new("tor", "alice", &["--tor"]);
    let site = website().to_string();
    let invite = bob.ok(&["new", "lounge"]);
    bob.ok(&["expose", &site, "--port", "80"]);
    alice.ok(&["join", &invite]);
    let (_map, at) = alice.map("bob.lounge:80");
    let started = Instant::now();
    assert!(get(at).unwrap().contains("GET /hello"));
    eprintln!("first page after {:?}", started.elapsed());
    let started = Instant::now();
    assert!(get(at).unwrap().contains("GET /hello"));
    eprintln!("second page after {:?}", started.elapsed());
    // Datagrams get there, too, if not in time for much.
    let (port, _) = game();
    bob.ok(&["expose", &port.to_string(), "--port", "5", "--udp", "--life", "1000"]);
    let (_map, at) = alice.map_with(&["bob.lounge:5", "--udp", "--life", "1000"]);
    play(at, "first");
    let started = Instant::now();
    assert!(play(at, "jump").ends_with(" jump"));
    eprintln!("a datagram there and back in {:?}", started.elapsed());
}

/// The same, and nobody asks for a direct link: over Tor there's one anyway,
/// since it shows nobody's address.
#[test]
#[ignore]
fn a_direct_link_over_tor() {
    let people = ["bob", "alice", "mika"];
    let [bob, alice, mika] = std::thread::scope(|s| {
        let start = |name| s.spawn(move || Person::new("tord", name, &["--tor"]));
        people.map(start).map(|t| t.join().unwrap())
    });
    let site = website().to_string();
    let first = bob.ok(&["new", "lounge"]);
    let second = bob.ok(&["invite", "lounge"]);
    std::thread::scope(|s| {
        s.spawn(|| alice.ok(&["join", &first]));
        s.spawn(|| mika.ok(&["join", &second]));
    });
    until("alice should see mika", || alice.ok(&["ls"]).contains("mika.lounge"));
    mika.ok(&["expose", &site, "--port", "80"]);
    let (_map, at) = alice.map("mika.lounge:80");
    let started = Instant::now();
    get(at).unwrap();
    eprintln!("first page, through bob, after {:?}", started.elapsed());
    while !alice.ok(&["ls"]).contains("direct link") {
        assert!(started.elapsed() < Duration::from_secs(240), "no direct link");
        std::thread::sleep(Duration::from_secs(1));
    }
    eprintln!("direct link after {:?}", started.elapsed());
    for _ in 0..3 {
        let started = Instant::now();
        assert!(get(at).unwrap().contains("GET /hello"));
        eprintln!("a page over it takes {:?}", started.elapsed());
    }
}
