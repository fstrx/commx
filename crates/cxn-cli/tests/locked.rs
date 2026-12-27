//! A hostile website in a real browser. It must work, and get nowhere.
//!
//! Needs a browser: `CXN_BROWSER=/path/to/it cargo test -p cxn-cli --test
//! locked -- --ignored --nocapture`.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Somebody else's ports on this machine: who knocked?
struct Canary {
    tcp: u16,
    udp: u16,
    heard: Arc<Mutex<Vec<String>>>,
}

impl Canary {
    fn new() -> Self {
        let heard: Arc<Mutex<Vec<String>>> = Arc::default();
        // One port number for both kinds of address.
        let four = TcpListener::bind("0.0.0.0:0").unwrap();
        let tcp = four.local_addr().unwrap().port();
        let six = TcpListener::bind(("::1", tcp)).ok();
        for l in [Some(four), six].into_iter().flatten() {
            let heard = heard.clone();
            std::thread::spawn(move || {
                for mut s in l.incoming().flatten() {
                    let heard = heard.clone();
                    std::thread::spawn(move || {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0; 200];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let first = String::from_utf8_lossy(&buf[..n]);
                        let first = first.lines().next().unwrap_or_default();
                        let first: String = first.chars().take(30).collect();
                        heard.lock().unwrap().push(format!("tcp: {first:?}"));
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    });
                }
            });
        }
        let u = UdpSocket::bind("0.0.0.0:0").unwrap();
        let udp = u.local_addr().unwrap().port();
        let h = heard.clone();
        std::thread::spawn(move || {
            let mut buf = [0; 2000];
            while let Ok((n, _)) = u.recv_from(&mut buf) {
                h.lock().unwrap().push(format!("udp: {n} bytes"));
            }
        });
        Self { tcp, udp, heard }
    }

    fn take(&self) -> Vec<String> {
        let mut v = std::mem::take(&mut *self.heard.lock().unwrap());
        v.sort();
        v.dedup();
        v
    }
}

/// Bob's website, and what its page reports. Also every path asked for.
fn website(canary: &Canary, other: &str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let page = include_str!("escape.html")
        .replace("@TCP@", &canary.tcp.to_string())
        .replace("@UDP@", &canary.udp.to_string())
        .replace("@IP@", &lan_ip().to_string())
        .replace("@OTHER@", other);
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (page, seen) = (page.clone(), seen.clone());
            std::thread::spawn(move || serve(s, &page, &seen));
        }
    });
    (port, log)
}

fn serve(mut s: TcpStream, page: &str, seen: &Mutex<Vec<String>>) -> Option<()> {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let (mut all, mut buf) = (Vec::new(), [0; 4096]);
    loop {
        let n = s.read(&mut buf).ok().filter(|n| *n > 0)?;
        all.extend(&buf[..n]);
        let text = String::from_utf8_lossy(&all).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let length = head
            .lines()
            .find_map(|l| l.to_lowercase().strip_prefix("content-length:")?.trim().parse().ok());
        if body.len() < length.unwrap_or(0) {
            continue;
        }
        let first = head.lines().next()?;
        seen.lock().unwrap().push(format!("{first} {body}"));
        let body = if first.starts_with("GET / ") { page } else { "" };
        write!(
            s,
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .ok()?;
        return Some(());
    }
}

fn lan_ip() -> IpAddr {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("192.0.2.1:9").map(|_| s.local_addr().unwrap().ip()).unwrap_or([127, 0, 0, 1].into())
}

fn report(log: &Mutex<Vec<String>>) -> serde_json::Value {
    let started = Instant::now();
    loop {
        let found = log
            .lock()
            .unwrap()
            .iter()
            .find_map(|l| l.strip_prefix("POST /report HTTP/1.1 ").map(str::to_string));
        if let Some(r) = found {
            return serde_json::from_str(&r).unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(60), "no report: {:?}", log.lock());
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Ended with Ctrl-C if it's `cxn`, so that it tidies up. A browser may not
/// listen to that.
struct Killed(Child, bool);

impl Drop for Killed {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let how = if self.1 { libc::SIGINT } else { libc::SIGKILL };
            libc::kill(self.0.id() as i32, how);
        }
        #[cfg(not(unix))]
        let _ = (self.1, self.0.kill());
        let _ = self.0.wait();
    }
}

fn cxn(dir: &Path, name: &str, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cxn"));
    c.args(args).env("CXN_DIR", dir).env("CXN_NAME", name).stdin(Stdio::null());
    c
}

fn ok(dir: &Path, name: &str, args: &[&str]) -> String {
    let o = cxn(dir, name, args).output().unwrap();
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}

#[test]
#[ignore]
fn a_hostile_page_gets_nowhere() {
    let browser = PathBuf::from(std::env::var("CXN_BROWSER").expect("CXN_BROWSER=path"));
    let firefox = browser.to_string_lossy().to_lowercase().contains("firefox");
    let headless = if firefox { "--headless" } else { "--headless=new" };
    let tmp = std::env::temp_dir().join(format!("cxn-{}-locked", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let (bob, alice, plain) = (tmp.join("b"), tmp.join("a"), tmp.join("plain"));
    std::fs::create_dir_all(&plain).unwrap();

    // First without the lock, or "nothing got out" would prove nothing.
    let canary = Canary::new();
    let (port, log) = website(&canary, "localhost:1");
    let mut c = Command::new(&browser);
    if firefox {
        c.arg("--no-remote").arg("--profile").arg(&plain);
    } else {
        c.arg("--no-first-run").arg(format!("--user-data-dir={}", plain.display()));
    }
    c.arg(headless).arg(format!("http://localhost:{port}/"));
    let open = Killed(c.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap(), false);
    let r = report(&log);
    drop(open);
    let heard = canary.take();
    println!("unlocked: {r:#}\nheard: {heard:#?}");
    assert!(heard.iter().any(|h| h.contains("/fetch")), "the test itself is broken");
    assert!(heard.iter().any(|h| h.starts_with("udp")), "the test itself is broken");

    // Now for real.
    let direct = ["start", "--listen", "127.0.0.1:0"];
    ok(&bob, "bob", &direct);
    ok(&alice, "alice", &direct);
    let canary = Canary::new();
    // Alice exposes something too, and Bob's page may use that, as any page may
    // ask any site.
    let (hers, her_log) = website(&canary, "localhost:1");
    let (port, log) = website(&canary, &format!("alice--lounge.localhost:{hers}"));
    ok(&alice, "alice", &["join", &ok(&bob, "bob", &["new", "lounge"])]);
    ok(&bob, "bob", &["expose", &port.to_string(), "--port", "8080"]);
    ok(&alice, "alice", &["expose", &hers.to_string()]);
    let open = cxn(&alice, "alice", &["open", "bob.lounge:8080"])
        .env("CXN_TEST_BROWSER_ARGS", headless)
        .spawn()
        .unwrap();
    let open = Killed(open, true);
    let r = report(&log);
    let heard = canary.take();
    println!("locked: {r:#}\nheard: {heard:#?}\nasked: {:#?}", log.lock().unwrap().len());
    assert_eq!(heard, Vec::<String>::new());
    assert_eq!(r["secure"], true);
    assert_eq!(r["subtle"], true);
    assert_eq!(r["cookies"], "mine=1", "a cookie for everyone's sites");
    assert_eq!(r["other"], "worked");
    assert!(her_log.lock().unwrap().iter().all(|l| !l.contains("cookie")));
    let own_ws = log.lock().unwrap().iter().any(|l| l.starts_with("GET /own-ws"));
    assert!(own_ws, "WebSockets should work");
    // What it would show the other end about this machine.
    let shown = r["candidates"].to_string();
    assert!(!shown.contains(&lan_ip().to_string()), "{shown}");

    // Nothing stays.
    assert!(alice.join("browsers").read_dir().unwrap().next().is_some());
    drop(open);
    if cfg!(unix) {
        assert!(alice.join("browsers").read_dir().unwrap().next().is_none());
    }
    ok(&alice, "alice", &["stop"]);
    ok(&bob, "bob", &["stop"]);
    let _ = std::fs::remove_dir_all(&tmp);
}
