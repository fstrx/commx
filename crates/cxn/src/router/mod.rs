//! Asking the home router to let others in: PCP, NAT-PMP or UPnP, whichever it
//! speaks. Nobody outside the home network is asked anything.
//!
//! What a router says is only believed about itself: a wrong answer can make
//! an invite useless, but not send us anywhere.

mod gateway;
mod pmp;
#[cfg(test)]
mod tests;
mod upnp;

use rand::{rngs::OsRng, Rng, RngCore};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

/// If we vanish without a word, the port closes by itself after this.
const LEASE: Duration = Duration::from_secs(60 * 60);
/// Ask again at least this often: a router that was restarted has forgotten.
const RENEW: Duration = Duration::from_secs(10 * 60);
/// After a failure, longer each time.
const RETRY: Duration = Duration::from_secs(60);
/// What we give a router to close the port again when we stop.
const GOODBYE: Duration = Duration::from_secs(2);
/// Ports to try, if somebody has the first one.
const TRIES: usize = 4;

/// Why there's no open port.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Closed {
    #[error("this node only takes connections from this machine")]
    OnlyHere,
    #[error("there's no router here that we could ask")]
    NoRouter,
    #[error(
        "the router doesn't open ports when asked; UPnP or NAT-PMP may be off in its settings"
    )]
    Unwilling,
    #[error("the router refused: {0}")]
    Refused(String),
    #[error("the router isn't on the internet itself: the provider shares one address among many customers, or there's a second router")]
    Shared,
}

/// How others get to us from the internet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    /// The router's address and the port that leads to us.
    pub v4: Result<SocketAddr, Closed>,
    /// Our own address, if we have one everyone can get to. Routers mostly
    /// let nothing in there, though.
    pub v6: Option<SocketAddr>,
    /// The router agreed to let others in at `v6`.
    pub v6_open: bool,
}

impl std::fmt::Display for Reach {
    /// For the person whose router it is.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let no = match &self.v4 {
            Ok(at) => {
                return write!(
                    f,
                    "open to the internet at {at}; whoever sees an invite sees that address"
                )
            }
            Err(no) => no,
        };
        write!(f, "couldn't open a port: {no}. ")?;
        f.write_str(match (self.v6, self.v6_open) {
            (Some(_), true) => "But it's open over IPv6, for friends who have that too",
            (Some(_), false) => {
                "Friends who have IPv6 may get through anyway, if your router lets them"
            }
            (None, _) => "Friends outside your network can't join, unless you use Tor",
        })
    }
}

impl Reach {
    /// Where to try.
    pub(crate) fn addrs(&self) -> impl Iterator<Item = SocketAddr> {
        self.v4.clone().ok().into_iter().chain(self.v6)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proto {
    Tcp,
    Udp,
}

/// One port at the router that leads to us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mapping {
    outside: SocketAddrV4,
    /// How long the router keeps it without hearing from us.
    lease: Duration,
}

/// Where to ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Router {
    pmp: SocketAddrV4,
    /// Where to shout for UPnP devices.
    ssdp: SocketAddrV4,
}

impl Router {
    fn find() -> Option<Self> {
        let at = gateway::find()?;
        Some(Self {
            pmp: SocketAddrV4::new(at, 5351),
            ssdp: SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
        })
    }
}

/// What a router was found to speak.
enum Speaks {
    Pmp(pmp::Client),
    Upnp(upnp::Client),
}

impl Speaks {
    async fn find(r: Router) -> Option<Self> {
        // Smaller, quicker, and leases always work.
        if let Some(c) = pmp::Client::find(r.pmp).await {
            return Some(Self::Pmp(c));
        }
        upnp::Client::find(r.ssdp, *r.pmp.ip()).await.map(Self::Upnp)
    }

    async fn open(&self, p: Proto, port: u16, want: u16, n: &[u8; 12]) -> Result<Mapping, Closed> {
        match self {
            Self::Pmp(c) => c.open(p, port, want, LEASE, n).await,
            Self::Upnp(c) => c.open(p, port, want, LEASE).await,
        }
    }

    async fn close(&self, p: Proto, port: u16, outside: u16, n: &[u8; 12]) {
        match self {
            Self::Pmp(c) => c.close(p, port, n).await,
            Self::Upnp(c) => c.close(p, port, outside).await,
        }
    }
}

/// Which address we have towards `at`. Sends nothing.
fn from_where(at: SocketAddr) -> Option<IpAddr> {
    let any = if at.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let s = std::net::UdpSocket::bind(any).ok()?;
    s.connect(at).ok()?;
    Some(s.local_addr().ok()?.ip())
}

/// The address our connections to the internet come from right now.
pub(crate) fn way_out() -> Option<IpAddr> {
    let v4 = || from_where(SocketAddr::from(([192, 0, 2, 1], 9)));
    v4().or_else(|| public_v6().map(IpAddr::V6)).filter(|ip| is_ours(*ip))
}

/// Does this machine still have that address?
pub(crate) fn is_ours(ip: IpAddr) -> bool {
    std::net::UdpSocket::bind((ip, 0)).is_ok()
}

fn me(router: SocketAddrV4) -> Option<Ipv4Addr> {
    match from_where(router.into())? {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// Can everyone get to this address?
pub(crate) fn is_public(ip: IpAddr) -> bool {
    let ip = match ip.to_canonical() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => {
            let s = ip.segments();
            return s[0] & 0xe000 == 0x2000 && !(s[0] == 0x2001 && s[1] == 0xdb8);
        }
    };
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        // Between a provider and its customers.
        || (a == 100 && b & 0xc0 == 64)
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && b & 0xfe == 18))
}

/// Our IPv6 address, if we have one everyone could get to.
pub(crate) fn public_v6() -> Option<Ipv6Addr> {
    let far = SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 9, 0, 0);
    match from_where(far.into())? {
        IpAddr::V6(ip) if is_public(ip.into()) => Some(ip),
        _ => None,
    }
}

fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ports kept open at the router for as long as this lives.
pub(crate) struct Open {
    state: watch::Receiver<Option<Reach>>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Open {
    /// For the port we listen on, and the same one for UDP if `udp`.
    pub fn start(listen: SocketAddr, udp: bool) -> Self {
        Self::start_with(listen, udp, Router::find)
    }

    fn start_with<F>(listen: SocketAddr, udp: bool, router: F) -> Self
    where
        F: Fn() -> Option<Router> + Send + 'static,
    {
        let (tx, state) = watch::channel(None);
        let (stop, stopped) = oneshot::channel();
        let keeper = Keeper {
            listen,
            udp,
            router: Box::new(router),
            nonce: {
                let mut n = [0; 12];
                OsRng.fill_bytes(&mut n);
                n
            },
            now: None,
        };
        let task = tokio::spawn(keeper.run(tx, stopped));
        Self { state, stop: Mutex::new(Some(stop)), task: Mutex::new(Some(task)) }
    }

    /// The router's first answer, or the latest.
    pub async fn reach(&self) -> Reach {
        let mut state = self.state.clone();
        let res = state.wait_for(Option::is_some).await;
        let none = Reach { v4: Err(Closed::Unwilling), v6: None, v6_open: false };
        res.ok().and_then(|r| r.clone()).unwrap_or(none)
    }

    pub fn now(&self) -> Option<Reach> {
        self.state.borrow().clone()
    }

    /// Close them, and wait a moment for the router to hear it. Dropping this
    /// closes them too, if the program goes on for long enough.
    pub async fn close(&self) {
        drop(hold(&self.stop).take());
        let task = hold(&self.task).take();
        if let Some(task) = task {
            let _ = tokio::time::timeout(GOODBYE, task).await;
        }
    }
}

/// What we have at a router.
struct Have {
    router: Router,
    speaks: Speaks,
    tcp: Option<Mapping>,
    udp: Option<Mapping>,
    /// Our IPv6 address, and what the router calls the ways to it.
    holes: Option<(Ipv6Addr, Vec<u16>)>,
}

struct Keeper {
    listen: SocketAddr,
    udp: bool,
    router: Box<dyn Fn() -> Option<Router> + Send>,
    nonce: [u8; 12],
    now: Option<Have>,
}

impl Keeper {
    async fn run(mut self, tx: watch::Sender<Option<Reach>>, mut stopped: oneshot::Receiver<()>) {
        let mut failed = 0u32;
        loop {
            // Not cut short: a port that was just opened has to be closed.
            let reach = self.refresh().await;
            let pause = match (&reach.v4, self.now.as_ref().and_then(|h| h.tcp)) {
                (Ok(_), Some(m)) => {
                    failed = 0;
                    (m.lease / 2).clamp(Duration::from_secs(20), RENEW)
                }
                _ => {
                    failed += 1;
                    RETRY * (1 << failed.min(6).saturating_sub(1))
                }
            };
            tx.send_replace(Some(reach));
            tokio::select! {
                _ = &mut stopped => break,
                () = tokio::time::sleep(pause) => {}
            }
        }
        self.close().await;
    }

    async fn refresh(&mut self) -> Reach {
        // Addresses change; the interface may even be another one now.
        let ip = self.listen.ip();
        let v6 = (ip.is_unspecified() && ip.is_ipv6()).then(public_v6).flatten();
        let v4 = if ip.is_loopback() { Err(Closed::OnlyHere) } else { self.refresh_v4().await };
        let v6_open = match v6 {
            Some(ip) => self.refresh_v6(ip).await,
            None => false,
        };
        let v6 = v6.map(|ip| SocketAddr::new(ip.into(), self.listen.port()));
        Reach { v4: v4.map(SocketAddr::V4), v6, v6_open }
    }

    async fn refresh_v4(&mut self) -> Result<SocketAddrV4, Closed> {
        let router = (self.router)().ok_or(Closed::NoRouter)?;
        // Somewhere else now: what we had there isn't ours to close from here.
        self.now = self.now.take().filter(|h| h.router == router);
        if self.now.is_none() {
            let speaks = Speaks::find(router).await.ok_or(Closed::Unwilling)?;
            self.now = Some(Have { router, speaks, tcp: None, udp: None, holes: None });
        }
        let (port, nonce, with_udp) = (self.listen.port(), self.nonce, self.udp);
        let Some(have) = &mut self.now else { return Err(Closed::Unwilling) };
        let res = have.open(port, with_udp, &nonce).await;
        match res {
            Ok(at) if is_public((*at.ip()).into()) => Ok(at),
            // Open, but it leads nowhere.
            Ok(_) => {
                have.close(port, &nonce).await;
                Err(Closed::Shared)
            }
            Err(Closed::Unwilling) => {
                // It spoke to us before. Look for it anew next time.
                self.now = None;
                Err(Closed::Unwilling)
            }
            Err(e) => Err(e),
        }
    }

    async fn refresh_v6(&mut self, ip: Ipv6Addr) -> bool {
        let (port, with_udp) = (self.listen.port(), self.udp);
        let Some(Have { speaks: Speaks::Upnp(c), holes, .. }) = &mut self.now else {
            return false;
        };
        if let Some((was, ids)) = holes.take() {
            let mut fine = was == ip;
            for id in &ids {
                fine = fine && c.keep_pinhole(*id, LEASE).await;
            }
            if fine {
                *holes = Some((was, ids));
                return true;
            }
            for id in ids {
                c.close_pinhole(id).await;
            }
        }
        let Some(tcp) = c.pinhole(Proto::Tcp, (ip, port), LEASE).await else { return false };
        let mut ids = vec![tcp];
        if with_udp {
            ids.extend(c.pinhole(Proto::Udp, (ip, port), LEASE).await);
        }
        *holes = Some((ip, ids));
        true
    }

    async fn close(&mut self) {
        let (port, nonce) = (self.listen.port(), self.nonce);
        if let Some(mut have) = self.now.take() {
            have.close(port, &nonce).await;
            if let (Speaks::Upnp(c), Some((_, ids))) = (&have.speaks, have.holes.take()) {
                for id in ids {
                    c.close_pinhole(id).await;
                }
            }
        }
    }
}

impl Have {
    /// Both on the same port outside, since an invite names only one.
    async fn open(&mut self, port: u16, udp: bool, n: &[u8; 12]) -> Result<SocketAddrV4, Closed> {
        let mut want = self.tcp.map_or(port, |m| m.outside.port());
        let mut last = Closed::Unwilling;
        for _ in 0..TRIES {
            let tcp = match self.speaks.open(Proto::Tcp, port, want, n).await {
                Ok(m) => m,
                Err(Closed::Unwilling) => return Err(Closed::Unwilling),
                Err(e) => {
                    last = e;
                    want = OsRng.gen_range(20_000..60_000);
                    continue;
                }
            };
            self.tcp = Some(tcp);
            if !udp {
                return Ok(tcp.outside);
            }
            let there = tcp.outside.port();
            let res = self.speaks.open(Proto::Udp, port, there, n).await;
            self.udp = res.ok();
            if self.udp.is_none_or(|u| u.outside.port() == there) {
                // Without UDP everything still works over TCP.
                return Ok(tcp.outside);
            }
            self.close(port, n).await;
            want = OsRng.gen_range(20_000..60_000);
            last = Closed::Refused("the port is taken".into());
        }
        Err(last)
    }

    async fn close(&mut self, port: u16, n: &[u8; 12]) {
        for (p, m) in [(Proto::Tcp, self.tcp.take()), (Proto::Udp, self.udp.take())] {
            if let Some(m) = m {
                self.speaks.close(p, port, m.outside.port(), n).await;
            }
        }
    }
}
