//! PCP (RFC 6887) and its older sibling NAT-PMP (RFC 6886): one small packet
//! each way, on the same port.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;

use super::{Closed, Mapping, Proto};

const PCP: u8 = 2;
const MAP: u8 = 1;
const ANSWER: u8 = 0x80;
/// How long to wait after each time we ask.
const WAITS: [Duration; 3] =
    [Duration::from_millis(250), Duration::from_millis(500), Duration::from_millis(1000)];

pub struct Client {
    at: SocketAddrV4,
    pcp: bool,
}

/// Send `asks` until `read` makes sense of an answer. Only the router's
/// answers get here: the socket is connected to it.
async fn ask<T>(at: SocketAddrV4, asks: &[&[u8]], read: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    sock.connect(at).await.ok()?;
    let mut buf = [0u8; 1100];
    for wait in WAITS {
        for a in asks {
            sock.send(a).await.ok()?;
        }
        let answer = async {
            loop {
                // An error: nobody listens there.
                let n = sock.recv(&mut buf).await.ok()?;
                if let Some(t) = read(&buf[..n]) {
                    return Some(t);
                }
            }
        };
        if let Ok(res) = tokio::time::timeout(wait, answer).await {
            return res;
        }
    }
    None
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn refused(pcp: bool, code: u16) -> Closed {
    Closed::Refused(match (pcp, code) {
        (_, 2) => "it isn't allowed to".into(),
        (false, 3) | (true, 7) => "it has no connection itself".into(),
        (false, 4) | (true, 8 | 10) => "it has no ports left".into(),
        (true, 12) => "there's another router in between".into(),
        (true, c) => format!("PCP error {c}"),
        (false, c) => format!("NAT-PMP error {c}"),
    })
}

/// What starts every PCP request.
fn head(op: u8, lease: u32, me: Ipv4Addr) -> Vec<u8> {
    let mut m = vec![PCP, op, 0, 0];
    m.extend(lease.to_be_bytes());
    m.extend(me.to_ipv6_mapped().octets());
    m
}

impl Client {
    pub async fn find(at: SocketAddrV4) -> Option<Self> {
        let hello = head(0, 0, super::me(at)?);
        let asks: [&[u8]; 2] = [&hello, &[0, 0]];
        let pcp = ask(at, &asks, |b| match *b {
            [PCP, ANSWER, _, 0, ..] => Some(true),
            [0, ANSWER, 0, 0, ..] if b.len() >= 12 => Some(false),
            _ => None,
        });
        Some(Self { at, pcp: pcp.await? })
    }

    pub async fn open(
        &self,
        p: Proto,
        port: u16,
        want: u16,
        lease: Duration,
        nonce: &[u8; 12],
    ) -> Result<Mapping, Closed> {
        let lease = lease.as_secs() as u32;
        if self.pcp {
            return self.map(p, port, want, lease, nonce).await;
        }
        let op = if p == Proto::Udp { 1 } else { 2 };
        let (outside, lease) = self.pmp(op, port, want, lease).await?;
        let ip = ask(self.at, &[&[0, 0]], |b| match *b {
            [0, ANSWER, 0, 0, _, _, _, _, a, b, c, d, ..] => Some(Ipv4Addr::new(a, b, c, d)),
            _ => None,
        });
        let ip = ip.await.ok_or(Closed::Unwilling)?;
        Ok(Mapping { outside: SocketAddrV4::new(ip, outside), lease })
    }

    async fn pmp(
        &self,
        op: u8,
        port: u16,
        want: u16,
        lease: u32,
    ) -> Result<(u16, Duration), Closed> {
        let mut m = vec![0, op, 0, 0];
        m.extend(port.to_be_bytes());
        m.extend(want.to_be_bytes());
        m.extend(lease.to_be_bytes());
        let read = |b: &[u8]| {
            let ours = b.len() >= 16 && b[..2] == [0, ANSWER | op] && u16_at(b, 8)? == port;
            ours.then_some(())?;
            Some(match u16_at(b, 2)? {
                0 => Ok((u16_at(b, 10)?, Duration::from_secs(u32_at(b, 12)?.into()))),
                code => Err(refused(false, code)),
            })
        };
        ask(self.at, &[&m], read).await.unwrap_or(Err(Closed::Unwilling))
    }

    async fn map(
        &self,
        p: Proto,
        port: u16,
        want: u16,
        lease: u32,
        nonce: &[u8; 12],
    ) -> Result<Mapping, Closed> {
        let me = super::me(self.at).ok_or(Closed::NoRouter)?;
        let mut m = head(MAP, lease, me);
        let kind = if p == Proto::Udp { 17 } else { 6 };
        m.extend(nonce);
        m.extend([kind, 0, 0, 0]);
        m.extend(port.to_be_bytes());
        m.extend(want.to_be_bytes());
        m.extend(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
        let read = |b: &[u8]| {
            let ours = b.len() >= 60
                && b[..2] == [PCP, ANSWER | MAP]
                && b[24..36] == *nonce
                && b[36] == kind
                && u16_at(b, 40)? == port;
            ours.then_some(())?;
            if b[3] != 0 {
                return Some(Err(refused(true, b[3].into())));
            }
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[44..60]).ok()?).to_ipv4_mapped()?;
            Some(Ok(Mapping {
                outside: SocketAddrV4::new(ip, u16_at(b, 42)?),
                lease: Duration::from_secs(u32_at(b, 4)?.into()),
            }))
        };
        ask(self.at, &[&m], read).await.unwrap_or(Err(Closed::Unwilling))
    }

    pub async fn close(&self, p: Proto, port: u16, nonce: &[u8; 12]) {
        // A lease of nothing. To NAT-PMP that has to come without a wish.
        let _ = if self.pcp {
            self.map(p, port, 0, 0, nonce).await.err()
        } else {
            self.pmp(if p == Proto::Udp { 1 } else { 2 }, port, 0, 0).await.err()
        };
    }
}
