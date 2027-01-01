//! Asking a server outside which address our packets come from (STUN, RFC 8489).
//! Only the one the user named, and only when it's needed.

use rand::{rngs::OsRng, RngCore};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;

const PORT: u16 = 3478;
/// How long to wait for an answer, each time we ask. Somebody else is waiting
/// for us meanwhile.
const WAITS: [Duration; 3] =
    [Duration::from_millis(300), Duration::from_millis(500), Duration::from_millis(700)];
/// To find its address.
const LOOKUP: Duration = Duration::from_millis(1000);
const MAGIC: u32 = 0x2112_A442;
const REQUEST: u16 = 0x0001;
const ANSWER: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Where `sock` is seen from outside. Other packets that come in meanwhile are
/// lost.
pub(super) async fn ask(sock: &UdpSocket, server: &str) -> Option<SocketAddrV4> {
    let to = tokio::time::timeout(LOOKUP, resolve(server)).await.ok()??;
    let mut id = [0u8; 12];
    OsRng.fill_bytes(&mut id);
    let ask = request(&id);
    for wait in WAITS {
        // No network for a moment is no reason to stop.
        let _ = sock.send_to(&ask, to).await;
        let answer = async {
            let mut buf = [0u8; 1500];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((n, from)) if from == to => {
                        if let Some(at) = parse(&buf[..n], &id) {
                            return at;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        };
        if let Ok(at) = tokio::time::timeout(wait, answer).await {
            return Some(at);
        }
    }
    None
}

/// `host` or `host:port`.
async fn resolve(server: &str) -> Option<SocketAddr> {
    let (host, port) = split(server)?;
    tokio::net::lookup_host((host, port)).await.ok()?.find(SocketAddr::is_ipv4)
}

pub(super) fn split(server: &str) -> Option<(&str, u16)> {
    let (host, port) = match server.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p != 0)?),
        None => (server, PORT),
    };
    let fine = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
    (!host.is_empty() && host.chars().all(fine)).then_some((host, port))
}

fn request(id: &[u8; 12]) -> Vec<u8> {
    [&REQUEST.to_be_bytes()[..], &[0, 0], &MAGIC.to_be_bytes(), id].concat()
}

fn parse(msg: &[u8], id: &[u8; 12]) -> Option<SocketAddrV4> {
    let u16_at = |b: &[u8], i: usize| Some(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?));
    let (kind, len) = (u16_at(msg, 0)?, u16_at(msg, 2)? as usize);
    if kind != ANSWER || msg.get(4..8)? != MAGIC.to_be_bytes() || msg.get(8..20)? != id {
        return None;
    }
    let mut rest = msg.get(20..20 + len)?;
    while rest.len() >= 4 {
        let (kind, len) = (u16_at(rest, 0)?, u16_at(rest, 2)? as usize);
        let value = rest.get(4..4 + len)?;
        // Family 1 is IPv4.
        if kind == XOR_MAPPED_ADDRESS && len == 8 && value[1] == 1 {
            let port = u16_at(value, 2)? ^ (MAGIC >> 16) as u16;
            let ip = u32::from_be_bytes(value[4..8].try_into().ok()?) ^ MAGIC;
            return (port != 0).then(|| SocketAddrV4::new(Ipv4Addr::from(ip), port));
        }
        rest = rest.get(4 + len.next_multiple_of(4)..)?;
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn answer(id: &[u8], at: SocketAddrV4, family: u8) -> Vec<u8> {
        let (port, ip) = (at.port() ^ (MAGIC >> 16) as u16, u32::from(*at.ip()) ^ MAGIC);
        let mut attrs = vec![0x80, 0x22, 0, 5];
        attrs.extend(b"hello\0\0\0");
        attrs.extend([0, 0x20, 0, 8, 0, family]);
        attrs.extend(port.to_be_bytes());
        attrs.extend(ip.to_be_bytes());
        let mut m = ANSWER.to_be_bytes().to_vec();
        m.extend((attrs.len() as u16).to_be_bytes());
        m.extend(MAGIC.to_be_bytes());
        m.extend(id);
        m.extend(attrs);
        m
    }

    /// A server that says the truth, but for `shift` added to the port.
    /// Ignores the first `lazy` questions.
    pub(crate) async fn server(shift: u16, mut lazy: u32) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = s.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 100];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                assert_eq!((n, &buf[..8]), (20, &request(&[0; 12])[..8]));
                let SocketAddr::V4(mut from4) = from else { panic!() };
                if lazy > 0 {
                    lazy -= 1;
                    continue;
                }
                from4.set_port(from4.port().wrapping_add(shift));
                let _ = s.send_to(b"what?", from).await;
                let _ = s.send_to(&answer(&[9; 12], from4, 1), from).await;
                let _ = s.send_to(&answer(&buf[8..20], from4, 1), from).await;
            }
        });
        at
    }

    #[tokio::test]
    async fn we_learn_our_address() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        for lazy in [0, 1] {
            let s = server(7, lazy).await;
            let at = ask(&sock, &s.to_string()).await.unwrap();
            assert_eq!(at, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.wrapping_add(7)));
        }
        let silent = server(0, 9).await;
        assert_eq!(ask(&sock, &silent.to_string()).await, None);
    }

    /// Against somebody else's server:
    /// `STUN=host cargo test -p cxn --lib real_server -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn real_server() {
        let server = std::env::var("STUN").expect("STUN=host or host:port");
        let sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let started = std::time::Instant::now();
        let at = ask(&sock, &server).await.expect("no answer");
        assert!(crate::router::is_public((*at.ip()).into()), "not public");
        let same = at.port() == sock.local_addr().unwrap().port();
        println!("answered in {:?}, same port: {same}", started.elapsed());
    }

    #[test]
    fn nonsense_is_no_address() {
        let (id, at) = ([3; 12], "93.184.216.34:4790".parse().unwrap());
        let good = answer(&id, at, 1);
        assert_eq!(parse(&good, &id), Some(at));
        assert_eq!(parse(&good, &[4; 12]), None);
        assert_eq!(parse(&answer(&id, at, 2), &id), None);
        for n in 0..good.len() {
            assert_eq!(parse(&good[..n], &id), None);
            for bit in 0..8 {
                let mut bad = good.clone();
                bad[n] ^= 1 << bit;
                let _ = parse(&bad, &id);
            }
        }
    }

    #[test]
    fn names_of_servers() {
        assert_eq!(split("stun.example.com"), Some(("stun.example.com", 3478)));
        assert_eq!(split("203.0.113.5:19302"), Some(("203.0.113.5", 19302)));
        for bad in ["", ":3478", "a b", "a:0", "a:x", "stun:stun.example.com:3478", "http://a"] {
            assert_eq!(split(bad), None, "{bad}");
        }
    }
}
