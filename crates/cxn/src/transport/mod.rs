//! Encrypted, authenticated node-to-node channels.
//!
//! Every connection runs a Noise XX handshake with a key made for that
//! connection alone, then carries length-prefixed Noise transport messages. Underneath is either a
//! direct TCP stream or a Tor circuit; nothing above [`Transport`] knows which.

pub(crate) mod quic;
pub(crate) mod stun;
pub mod tor;

use anyhow::{anyhow, bail, Context, Result};
use commx_core::pq;
use commx_core::secmem::Locked;
use commx_core::wire::{self, WireMsg, NOISE_PROLOGUE};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

pub(crate) use quic::{Card, Hole, Pass};

use crate::noise::{Handshake, Opener, Sealer, Session, MAX_NOISE_MSG, TAG_LEN};
use crate::router::{is_ours, public_v6, way_out, Open, Reach};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Tor circuits are slow to build, and a brand-new onion takes a while to
/// publish its descriptor, so keep retrying for this long.
const TOR_DIAL_WINDOW: Duration = Duration::from_secs(180);
const TOR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// Most addresses anyone can make us try.
pub(crate) const MAX_ADDRS: usize = 4;
/// How long to knock before looking whether the port is still ours. The system
/// itself repeats a knock after a second or more, which is too rarely.
const KNOCK: Duration = Duration::from_millis(700);
/// Connections that turned out to be no good, before we stop knocking.
const MAX_SHAKES: u32 = 5;
/// How long a connection we're done with may take to close.
const LINGER: Duration = Duration::from_secs(2);

enum Mode {
    Tcp {
        advertise: String,
        /// Nobody outside this machine can reach us, on purpose.
        here_only: bool,
        also: Vec<SocketAddr>,
        /// Set once we were asked to be reachable from the internet.
        open: std::sync::OnceLock<Open>,
    },
    Tor {
        tor: std::sync::RwLock<Option<Arc<tor::Tor>>>,
        status: std::sync::Mutex<String>,
        /// Nobody we should hear from says anything.
        silent: std::sync::atomic::AtomicBool,
    },
}

/// How this node reaches others: dialing peers, accepting them, and giving each room
/// an address to put in invites.
pub struct Transport {
    mode: Mode,
    knocks: Knocks,
}

/// How to get through routers.
struct Knocks {
    tcp: bool,
    udp: bool,
    /// Who can tell us our IPv4 address outside, and the port. Nobody, unless
    /// the user picked one.
    stun: Option<String>,
}

impl Default for Knocks {
    fn default() -> Self {
        Self { tcp: true, udp: true, stun: None }
    }
}

/// Where a new room can be reached.
pub struct Endpoint {
    /// Goes into invites.
    pub addr: String,
    pub onion: Option<Onion>,
}

/// A room's onion service, and the loopback port only it leads to: what comes
/// in there can only be for that room, so one room's address can't be used to
/// find out what else runs here.
pub struct Onion {
    pub id: String,
    /// Clients without this key can't reach the service at all.
    pub client_key: Option<Locked<32>>,
    pub listener: TcpListener,
}

/// A free port to connect from, to someone who connects to us at the same
/// moment. Not the one we listen on: a system that lets two sockets share a
/// port lets others take it away from us, too.
#[derive(Debug)]
pub(crate) struct Spot {
    pub from: SocketAddr,
    /// Keeps the port ours until we start.
    held: TcpSocket,
    /// The same, from outside. For IPv4 that's a guess: most routers at home
    /// keep the number of the port.
    pub seen: SocketAddr,
}

impl Spot {
    fn at(ip: IpAddr, seen: IpAddr) -> Option<Self> {
        let held = Self::socket(SocketAddr::new(ip, 0)).ok()?;
        let from = held.local_addr().ok()?;
        Some(Self { from, held, seen: SocketAddr::new(seen, from.port()) })
    }

    /// Meet whoever is at `to`, who does the same. `shake` is what to do with
    /// a connection, and fails if it was no good. `None` if that happens too
    /// often: somebody is there, but nobody who wants us. Otherwise it never
    /// gives up.
    pub async fn meet<T, F>(self, to: SocketAddr, shake: impl Fn(TcpStream) -> F) -> Option<T>
    where
        F: std::future::Future<Output = Option<T>>,
    {
        let Self { from, held, .. } = self;
        let (mut held, mut failed) = (Some(held), 0);
        while failed < MAX_SHAKES {
            let knock = async {
                let s = held.take().map_or_else(|| Self::socket(from), Ok)?;
                s.connect(to).await
            };
            let mut met = tokio::time::timeout(KNOCK, knock).await.ok().and_then(Result::ok);
            // Not in step with them, or both could keep missing.
            let pause = rand::Rng::gen_range(&mut rand::rngs::OsRng, 20..80);
            let pause = tokio::time::Instant::now() + Duration::from_millis(pause);
            if met.is_none() {
                // Refused: they aren't there yet, or it's their turn to knock.
                met = Self::listen(from, to, pause).await.ok().flatten();
            }
            if let Some(s) = met {
                let _ = s.set_nodelay(true);
                if let Some(t) = shake(s).await {
                    return Some(t);
                }
                failed += 1;
            }
            tokio::time::sleep_until(pause).await;
        }
        None
    }

    fn socket(from: SocketAddr) -> std::io::Result<TcpSocket> {
        let s = if from.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        // Or an attempt that got somewhere keeps us off the port for a while.
        // On Windows it means something else, and there's no need.
        #[cfg(unix)]
        s.set_reuseaddr(true)?;
        s.bind(from)?;
        Ok(s)
    }

    async fn listen(
        from: SocketAddr,
        to: SocketAddr,
        until: tokio::time::Instant,
    ) -> std::io::Result<Option<TcpStream>> {
        let l = Self::socket(from)?.listen(4)?;
        let them = |from: SocketAddr| {
            (from.ip().to_canonical(), from.port()) == (to.ip().to_canonical(), to.port())
        };
        let come = async {
            loop {
                let (s, from) = l.accept().await?;
                if them(from) {
                    return Ok(Some(s));
                }
            }
        };
        if let Ok(res) = tokio::time::timeout_at(until, come).await {
            return res;
        }
        // They may have come just now, without the runtime having noticed.
        // Hanging up on them would cost them one of their attempts.
        let l = l.into_std()?;
        while let Ok((s, from)) = l.accept() {
            if them(from) {
                s.set_nonblocking(true)?;
                return TcpStream::from_std(s).map(Some);
            }
        }
        Ok(None)
    }
}

impl Transport {
    pub fn tcp(advertise: String) -> Self {
        let here_only = advertise.parse().is_ok_and(|a: SocketAddr| a.ip().is_loopback());
        let open = std::sync::OnceLock::new();
        let mode = Mode::Tcp { advertise, here_only, also: Vec::new(), open };
        Self { mode, knocks: Knocks::default() }
    }

    /// Don't knock over UDP.
    pub(crate) fn no_udp(mut self) -> Self {
        self.knocks.udp = false;
        self
    }

    #[cfg(test)]
    pub(crate) fn only_udp(mut self) -> Self {
        self.knocks.tcp = false;
        self
    }

    /// When knocking over UDP, ask this server (`host` or `host:port`) where
    /// we're seen.
    pub(crate) fn stun(mut self, server: String) -> Result<Self> {
        if stun::split(&server).is_none() {
            bail!("a STUN server is a name or an IPv4 address, maybe with :port");
        }
        self.knocks.stun = Some(server);
        Ok(self)
    }

    /// What we listen on. The address we advertise can be this machine's own
    /// just because we were offline when we looked.
    pub fn listening_at(mut self, at: SocketAddr) -> Self {
        if let Mode::Tcp { here_only, .. } = &mut self.mode {
            *here_only &= at.ip().is_loopback();
        }
        self
    }

    /// Do our networks live on this machine alone (as in tests)?
    pub(crate) fn here_only(&self) -> bool {
        matches!(self.mode, Mode::Tcp { here_only: true, .. })
    }

    /// More addresses to tell members who may connect directly.
    pub fn also_at(mut self, more: Vec<SocketAddr>) -> Self {
        if let Mode::Tcp { also, .. } = &mut self.mode {
            *also = more;
        }
        self
    }

    /// Where a member could connect to us, as plain addresses. None over Tor.
    pub(crate) async fn addresses(&self) -> Vec<String> {
        let Mode::Tcp { advertise, also, .. } = &self.mode else { return Vec::new() };
        // A name is for us to look up: they'd have to tell a stranger.
        let first = tokio::time::timeout(TCP_TIMEOUT, tokio::net::lookup_host(advertise)).await;
        let first = first.ok().and_then(|r| r.ok()).into_iter().flatten();
        let mut all: Vec<SocketAddr> = first.take(2).chain(also.iter().copied()).collect();
        all.extend(self.reach().iter().flat_map(Reach::addrs));
        let mut seen = std::collections::HashSet::new();
        all.retain(|a| seen.insert(*a));
        all.truncate(MAX_ADDRS);
        all.iter().map(|a| a.to_string()).collect()
    }

    /// Where to knock from: at most one spot for IPv6 and one for IPv4. `seen`
    /// is our IPv4 address outside, if somebody has told us. Over Tor nowhere,
    /// unless it's fine that they learn our address (`shown`).
    pub(crate) fn spots(&self, seen: Option<Ipv4Addr>, shown: bool) -> Vec<Spot> {
        if self.is_tor() && !shown || !self.knocks.tcp {
            return Vec::new();
        }
        if self.here_only() {
            let here = Ipv4Addr::LOCALHOST.into();
            return Spot::at(here, here).into_iter().collect();
        }
        let v6 = public_v6().and_then(|ip| Spot::at(ip.into(), ip.into()));
        let v4 = seen.and_then(|ip| Spot::at(Ipv4Addr::UNSPECIFIED.into(), ip.into()));
        v6.into_iter().chain(v4).collect()
    }

    /// The same for UDP. This is where somebody outside may be asked, if the
    /// user picked one.
    pub(crate) async fn holes(&self, seen: Option<Ipv4Addr>, shown: bool) -> Vec<Hole> {
        if self.is_tor() && !shown || !self.knocks.udp {
            return Vec::new();
        }
        let server = self.knocks.stun.as_deref();
        if self.here_only() {
            let here = match server {
                Some(_) => Hole::behind_router(server, None).await,
                None => Hole::at(Ipv4Addr::LOCALHOST.into()).await,
            };
            return here.into_iter().collect();
        }
        let v6 = match public_v6() {
            Some(ip) => Hole::at(ip.into()).await,
            None => None,
        };
        let v4 = Hole::behind_router(server, seen).await;
        v6.into_iter().chain(v4).collect()
    }

    /// Is there any address that others could knock at, though we use Tor?
    pub(crate) fn can_show_ip(&self) -> bool {
        let asks = self.knocks.udp && self.knocks.stun.is_some();
        self.here_only() || public_v6().is_some() || asks
    }

    /// Have the router let others in, from now until [`Self::close`], and
    /// wait for its answer. `at` is what we listen on. Not over Tor, where
    /// nobody needs it.
    pub async fn open_port(&self, at: SocketAddr, udp: bool) -> Result<Reach> {
        match &self.mode {
            Mode::Tcp { open, .. } => Ok(open.get_or_init(|| Open::start(at, udp)).reach().await),
            Mode::Tor { .. } => bail!("over Tor no port has to be open"),
        }
    }

    /// How others get to us from the internet, if we asked the router and it
    /// has answered.
    pub fn reach(&self) -> Option<Reach> {
        match &self.mode {
            Mode::Tcp { open, .. } => open.get()?.now(),
            Mode::Tor { .. } => None,
        }
    }

    /// Ports that were opened don't stay open.
    pub async fn close(&self) {
        if let Mode::Tcp { open, .. } = &self.mode {
            if let Some(open) = open.get() {
                open.close().await;
            }
        }
    }

    /// Every address that may lead to us, for an invite. `None` over Tor,
    /// where each network has its own.
    pub(crate) fn invite_addr(&self) -> Option<String> {
        let Mode::Tcp { advertise, .. } = &self.mode else { return None };
        let mut all: Vec<String> =
            self.reach().iter().flat_map(Reach::addrs).map(|a| a.to_string()).collect();
        // Last: from the inside, a router may not lead back in.
        if !all.contains(advertise) {
            all.push(advertise.clone());
        }
        Some(all.join(","))
    }

    pub fn tor() -> Self {
        let mode = Mode::Tor {
            tor: std::sync::RwLock::new(None),
            status: std::sync::Mutex::new("tor starting".into()),
            silent: Default::default(),
        };
        Self { mode, knocks: Knocks::default() }
    }

    pub fn is_tor(&self) -> bool {
        matches!(self.mode, Mode::Tor { .. })
    }

    /// Run tor under supervision: launch, bootstrap, then health-check. If
    /// tor dies, the slot is cleared (new rooms/joins report "not ready") and
    /// tor is relaunched with backoff. Rooms hosted on the dead instance lose
    /// their onions and end via the kill switch, as they should.
    pub fn start_tor(self: &Arc<Self>, opts: tor::TorOpts, dir: PathBuf) -> AbortHandle {
        let net = self.clone();
        crate::supervise::supervise("tor", move || {
            let (net, opts, dir) = (net.clone(), opts.clone(), dir.clone());
            async move { net.run_tor(&opts, &dir).await }
        })
    }

    async fn run_tor(&self, opts: &tor::TorOpts, dir: &std::path::Path) {
        let Mode::Tor { tor, status, silent } = &self.mode else {
            return std::future::pending().await;
        };
        let set = |s: String| *status.lock().unwrap_or_else(|e| e.into_inner()) = s;
        let slot = |t: Option<Arc<tor::Tor>>| *tor.write().unwrap_or_else(|e| e.into_inner()) = t;
        slot(None);
        set("tor starting".into());
        let t = match tor::Tor::launch(opts, dir).await {
            Ok(t) => Arc::new(t),
            Err(e) => {
                set(format!("tor failed: {e}"));
                // Don't hammer a missing/broken binary; supervisor backs off too.
                tokio::time::sleep(Duration::from_secs(10)).await;
                return;
            }
        };
        loop {
            match t.bootstrap_progress().await {
                Ok(100) => break,
                Ok(p) => set(format!("tor bootstrapping {p}%")),
                Err(e) => return set(format!("tor failed: {e}")),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        slot(Some(t.clone()));
        set("tor ready".into());
        let mut watch = tor::Watch::default();
        for second in 1u64.. {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let silent = silent.load(std::sync::atomic::Ordering::Relaxed);
            let now = std::time::Instant::now();
            if watch.is_time(now, way_out(), is_ours, silent) {
                let _ = t.start_over().await;
            }
            if second % 5 == 0 && t.bootstrap_progress().await.is_err() {
                slot(None);
                set("tor died; restarting".into());
                return;
            }
        }
    }

    /// Is it quiet everywhere, though it shouldn't be? Then our own way out may
    /// be dead.
    pub(crate) fn set_silent(&self, yes: bool) {
        if let Mode::Tor { silent, .. } = &self.mode {
            silent.store(yes, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn tor_ready(&self) -> Result<Arc<tor::Tor>> {
        match &self.mode {
            Mode::Tor { tor, status, .. } => {
                tor.read().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| {
                    anyhow!("not ready yet: {}", status.lock().unwrap_or_else(|e| e.into_inner()))
                })
            }
            Mode::Tcp { .. } => bail!("tor is off"),
        }
    }

    /// Our direct address (empty in Tor mode, where rooms have onions). The
    /// one on the internet, if there is one.
    pub fn advertised(&self) -> String {
        match &self.mode {
            Mode::Tcp { advertise, .. } => match self.reach().map(|r| r.v4) {
                Some(Ok(at)) => at.to_string(),
                _ => advertise.clone(),
            },
            Mode::Tor { .. } => String::new(),
        }
    }

    /// The same, as seen from this machine's own network.
    pub fn at_home(&self) -> String {
        match &self.mode {
            Mode::Tcp { advertise, .. } => advertise.clone(),
            Mode::Tor { .. } => String::new(),
        }
    }

    /// Short description for the status bar.
    pub fn label(&self) -> String {
        match &self.mode {
            Mode::Tcp { .. } => format!("tcp {}", self.advertised()),
            Mode::Tor { status, .. } => status.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    /// Address for a new room. `private`: only people holding the invite can
    /// connect (Tor only; browsers can't present the key, so not with --web).
    pub async fn room_endpoint(&self, private: bool) -> Result<Endpoint> {
        match &self.mode {
            Mode::Tcp { open, .. } => {
                // The first invite should have the address already.
                if let Some(open) = open.get() {
                    open.reach().await;
                }
                Ok(Endpoint { addr: self.advertised(), onion: None })
            }
            Mode::Tor { .. } => {
                let tor = self.tor_ready()?;
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let client_key = private.then(Locked::<32>::random);
                let public = client_key.as_ref().map(|k| {
                    *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*k.bytes()))
                        .as_bytes()
                });
                let id = tor.add_onion(listener.local_addr()?.port(), public.as_ref()).await?;
                let addr = format!("{id}.onion:{}", tor::ONION_PORT);
                Ok(Endpoint { addr, onion: Some(Onion { id, client_key, listener }) })
            }
        }
    }

    /// Take a room's onion service down (fire and forget).
    pub fn release(self: &Arc<Self>, onion_id: String) {
        let net = self.clone();
        tokio::spawn(async move {
            if let Ok(t) = net.tor_ready() {
                let _ = t.del_onion(&onion_id).await;
            }
        });
    }

    /// `onion_key`: from the invite, for services that need one.
    pub async fn dial(&self, addr: &str, onion_key: Option<&[u8; 32]>) -> Result<Conn> {
        let (host, port) =
            addr.rsplit_once(':').ok_or_else(|| anyhow!("address needs host:port"))?;
        let port: u16 = port.parse().context("bad port")?;
        let onion = host.ends_with(".onion");
        match &self.mode {
            Mode::Tcp { .. } => {
                if onion {
                    bail!(crate::Problem::NeedsTor);
                }
                let stream = tokio::time::timeout(TCP_TIMEOUT, TcpStream::connect(addr))
                    .await
                    .context("connect timed out")?
                    .with_context(|| format!("can't reach {addr}"))?;
                stream.set_nodelay(true)?;
                self.greet(Box::new(stream)).await
            }
            Mode::Tor { .. } => {
                // Never leak a clearnet connection (and our IP) in Tor mode.
                if !onion {
                    bail!("refusing non-onion address in tor mode");
                }
                let tor = self.tor_ready()?;
                if let Some(k) = onion_key {
                    tor.add_client_key(host, k).await?;
                }
                let deadline = Instant::now() + TOR_DIAL_WINDOW;
                let stream = loop {
                    match tor.connect(host, port).await {
                        Ok(s) => break s,
                        Err(e) if Instant::now() >= deadline => return Err(e),
                        Err(_) => tokio::time::sleep(Duration::from_secs(5)).await,
                    }
                };
                tokio::time::timeout(TOR_HANDSHAKE_TIMEOUT, handshake(Box::new(stream), true))
                    .await
                    .context("handshake timed out")?
            }
        }
    }

    /// The asking side, over a connection that's there already.
    pub(crate) async fn greet(&self, stream: Box<dyn Stream>) -> Result<Conn> {
        tokio::time::timeout(TCP_TIMEOUT, handshake(stream, true))
            .await
            .context("handshake timed out")?
    }

    pub async fn accept(listener: &TcpListener) -> Result<(TcpStream, IpAddr)> {
        let (stream, from) = listener.accept().await?;
        stream.set_nodelay(true)?;
        Ok((stream, from.ip().to_canonical()))
    }

    /// Either side.
    pub(crate) async fn shake(&self, stream: Box<dyn Stream>, asks: bool) -> Result<Conn> {
        match asks {
            true => self.greet(stream).await,
            false => self.respond(stream).await,
        }
    }

    /// The answering side, over any byte stream (a socket, a bridged
    /// WebSocket).
    pub async fn respond(&self, stream: Box<dyn Stream>) -> Result<Conn> {
        let limit = if self.is_tor() { TOR_HANDSHAKE_TIMEOUT } else { TCP_TIMEOUT };
        tokio::time::timeout(limit, handshake(stream, false))
            .await
            .context("handshake timed out")?
    }
}

pub struct Conn {
    pub reader: SecureReader,
    pub writer: SecureWriter,
    /// Unique per channel; aliases sign it to prove who's on the other end.
    /// Public: anyone who saw the handshake can compute it.
    pub handshake_hash: Vec<u8>,
    /// Known only to the two ends: derived from the hybrid X25519 + ML-KEM
    /// handshake (see `pq::derive_keys`).
    pub secret: Locked<32>,
}

pub struct SecureReader {
    io: ReadHalf<Box<dyn Stream>>,
    opener: Opener,
}

pub struct SecureWriter {
    io: WriteHalf<Box<dyn Stream>>,
    sealer: Sealer,
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    if len > MAX_NOISE_MSG {
        bail!("oversized frame");
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<()> {
    w.write_u32(bytes.len() as u32).await?;
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn handshake(stream: Box<dyn Stream>, initiator: bool) -> Result<Conn> {
    let mut hs = Handshake::new(initiator, NOISE_PROLOGUE)?;
    let (mut r, mut w) = tokio::io::split(stream);
    while !hs.finished() {
        if hs.our_turn() {
            write_frame(&mut w, &hs.write()?).await?;
        } else {
            hs.read(&read_frame(&mut r).await?)?;
        }
    }
    let Session { sealer, opener, hash, secret } = hs.finish(&pq::LINK)?;
    Ok(Conn {
        reader: SecureReader { io: r, opener },
        writer: SecureWriter { io: w, sealer },
        handshake_hash: hash,
        secret,
    })
}

/// Why a message didn't go out.
#[derive(Debug)]
pub enum SendError {
    /// It doesn't fit a frame. Nothing was sent; the connection is fine.
    TooLarge,
    /// The connection is broken.
    Broken(anyhow::Error),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::TooLarge => f.write_str("message too large for one frame"),
            SendError::Broken(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SendError {}

impl SecureWriter {
    pub async fn send(&mut self, msg: &WireMsg) -> std::result::Result<(), SendError> {
        let mut plain = Zeroizing::new(wire::encode(msg));
        if plain.len() > MAX_NOISE_MSG - TAG_LEN {
            return Err(SendError::TooLarge);
        }
        wire::pad(&mut plain, MAX_NOISE_MSG - TAG_LEN);
        let out = self.sealer.seal(&plain).map_err(SendError::Broken)?;
        write_frame(&mut self.io, &out).await.map_err(SendError::Broken)
    }

    /// Nothing more to say. The other direction stays open.
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(LINGER, self.io.shutdown()).await;
    }
}

impl SecureReader {
    /// Throw away what still comes in, until the other end closes too or
    /// takes too long.
    pub async fn drain(mut self) {
        let mut scrap = [0u8; 4096];
        let all = async { while matches!(self.io.read(&mut scrap).await, Ok(n) if n > 0) {} };
        let _ = tokio::time::timeout(LINGER, all).await;
    }

    pub async fn recv(&mut self) -> Result<WireMsg> {
        let frame = read_frame(&mut self.io).await?;
        wire::decode(&self.opener.open(&frame)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commx_core::wire::REKEY_EVERY;

    const PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

    async fn pair() -> (Conn, Conn) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(handshake(Box::new(a), true), handshake(Box::new(b), false));
        (x.unwrap(), y.unwrap())
    }

    #[tokio::test]
    async fn a_spot_is_for_one_visitor_only() {
        // Another test may take one of the ports before we do.
        for _ in 0..2 {
            if tokio::spawn(one_visitor()).await.is_ok() {
                return;
            }
        }
        one_visitor().await;
    }

    async fn one_visitor() {
        let tcp = Transport::tcp("127.0.0.1:1".into());
        let [ours, theirs, stranger] = [0; 3].map(|_| tcp.spots(None, false)[0].from);
        let visit = async {
            // Until we listen.
            let come = |from: SocketAddr| async move {
                loop {
                    if let Ok(s) = Spot::socket(from).unwrap().connect(ours).await {
                        return s;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let mut unwanted = come(stranger).await;
            (unwanted.read(&mut [0; 1]).await, come(theirs).await)
        };
        let until = tokio::time::Instant::now() + Duration::from_secs(4);
        let both = async { tokio::join!(visit, Spot::listen(ours, theirs, until)) };
        let ((hung_up, _), s) =
            tokio::time::timeout(Duration::from_secs(5), both).await.expect("let a stranger in");
        assert!(!matches!(hung_up, Ok(n) if n > 0));
        assert_eq!(s.unwrap().unwrap().peer_addr().unwrap(), theirs);
    }

    #[tokio::test]
    async fn channel_secret_is_shared_and_not_the_public_hash() {
        let (a, b) = pair().await;
        assert_eq!(a.handshake_hash, b.handshake_hash);
        assert_eq!(a.secret.bytes(), b.secret.bytes());
        assert_ne!(&a.secret.bytes()[..], &a.handshake_hash[..32]);
        let (c, _) = pair().await;
        assert_ne!(a.secret.bytes(), c.secret.bytes());
    }

    #[tokio::test]
    async fn a_message_too_big_for_a_frame_leaves_the_connection_working() {
        let (mut a, mut b) = pair().await;
        let huge = WireMsg::JoinDenied { reason: "x".repeat(MAX_NOISE_MSG) };
        assert!(matches!(a.writer.send(&huge).await, Err(SendError::TooLarge)));
        a.writer.send(&WireMsg::Heartbeat).await.unwrap();
        assert!(matches!(b.reader.recv().await.unwrap(), WireMsg::Heartbeat));
    }

    #[tokio::test]
    async fn rekeying_keeps_long_sessions_in_step() {
        let (mut a, mut b) = pair().await;
        for i in 0..(3 * REKEY_EVERY + 5) {
            a.writer.send(&WireMsg::JoinDenied { reason: format!("a{i}") }).await.unwrap();
            b.writer.send(&WireMsg::Heartbeat).await.unwrap();
            match b.reader.recv().await.unwrap() {
                WireMsg::JoinDenied { reason } => assert_eq!(reason, format!("a{i}")),
                _ => panic!(),
            }
            assert!(matches!(a.reader.recv().await.unwrap(), WireMsg::Heartbeat));
        }
    }

    #[tokio::test]
    async fn a_peer_that_skips_ml_kem_is_refused() {
        // Right prologue, but message 1 carries no ML-KEM key: no downgrade
        // to an X25519-only channel.
        let (a, b) = tokio::io::duplex(1 << 16);
        let ka = snow::Builder::new(PARAMS.parse().unwrap()).generate_keypair().unwrap();
        let classic = async move {
            let mut hs = snow::Builder::new(PARAMS.parse().unwrap())
                .prologue(NOISE_PROLOGUE)
                .local_private_key(&ka.private)
                .build_initiator()
                .unwrap();
            let (_r, mut w) = tokio::io::split(a);
            let mut buf = vec![0u8; MAX_NOISE_MSG];
            let n = hs.write_message(&[], &mut buf).unwrap();
            write_frame(&mut w, &buf[..n]).await.unwrap();
        };
        let (_, res) = tokio::join!(classic, handshake(Box::new(b), false));
        let err = res.err().expect("responder must refuse").to_string();
        assert!(err.contains("unexpected handshake payload"), "{err}");
    }

    #[tokio::test]
    async fn other_protocol_versions_fail_the_handshake() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let ka = snow::Builder::new(PARAMS.parse().unwrap()).generate_keypair().unwrap();
        // An old peer: no prologue, empty payloads.
        let old = async move {
            let mut hs = snow::Builder::new(PARAMS.parse().unwrap())
                .local_private_key(&ka.private)
                .build_initiator()
                .unwrap();
            let (mut r, mut w) = tokio::io::split(a);
            let mut buf = vec![0u8; MAX_NOISE_MSG];
            let n = hs.write_message(&[], &mut buf).unwrap();
            write_frame(&mut w, &buf[..n]).await.unwrap();
            // Today's node hangs up at message 1 (no ML-KEM key); a node on
            // another prologue would fail message 2. Either way: no channel.
            match read_frame(&mut r).await {
                Err(_) => true,
                Ok(msg) => hs.read_message(&msg, &mut buf).is_err(),
            }
        };
        let (old_failed, new) = tokio::join!(old, handshake(Box::new(b), false));
        assert!(old_failed);
        assert!(new.is_err());
    }
}
