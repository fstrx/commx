//! Encrypted, authenticated node-to-node channels.
//!
//! Every connection runs a Noise XX handshake with a key made for that
//! connection alone, then carries length-prefixed Noise transport messages. Underneath is either a
//! direct TCP stream or a Tor circuit; nothing above [`Transport`] knows which.

pub mod tor;

use anyhow::{anyhow, bail, Context, Result};
use commx_core::pq::{self, KemKeyPair, KEM_CT_LEN};
use commx_core::secmem::Locked;
use commx_core::wire::{
    self, WireMsg, HANDSHAKE_MSG1_PAYLOAD, HANDSHAKE_MSG2_PAYLOAD, HANDSHAKE_MSG3_PAYLOAD,
    HANDSHAKE_SECRET_LEN, NOISE_PROLOGUE, REKEY_EVERY,
};
use rand::{rngs::OsRng, RngCore};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const MAX_NOISE_MSG: usize = 65535;
const TAG_LEN: usize = 16;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Tor circuits are slow to build, and a brand-new onion takes a while to
/// publish its descriptor, so keep retrying for this long.
const TOR_DIAL_WINDOW: Duration = Duration::from_secs(180);
const TOR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a connection we're done with may take to close.
const LINGER: Duration = Duration::from_secs(2);

enum Mode {
    Tcp { advertise: String },
    Tor { tor: std::sync::RwLock<Option<Arc<tor::Tor>>>, status: std::sync::Mutex<String> },
}

/// How this node reaches others: dialing peers, accepting them, and giving each room
/// an address to put in invites.
pub struct Transport {
    mode: Mode,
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

impl Transport {
    pub fn tcp(advertise: String) -> Self {
        Self { mode: Mode::Tcp { advertise } }
    }

    pub fn tor() -> Self {
        let mode = Mode::Tor {
            tor: std::sync::RwLock::new(None),
            status: std::sync::Mutex::new("tor starting".into()),
        };
        Self { mode }
    }

    pub fn is_tor(&self) -> bool {
        matches!(self.mode, Mode::Tor { .. })
    }

    /// Run tor under supervision: launch, bootstrap, then health-check. If
    /// tor dies, the slot is cleared (new rooms/joins report "not ready") and
    /// tor is relaunched with backoff. Rooms hosted on the dead instance lose
    /// their onions and end via the kill switch, as they should.
    pub fn start_tor(self: &Arc<Self>, opts: tor::TorOpts, dir: PathBuf) {
        let net = self.clone();
        crate::supervise::supervise("tor", move || {
            let (net, opts, dir) = (net.clone(), opts.clone(), dir.clone());
            async move { net.run_tor(&opts, &dir).await }
        });
    }

    async fn run_tor(&self, opts: &tor::TorOpts, dir: &std::path::Path) {
        let Mode::Tor { tor, status } = &self.mode else { return std::future::pending().await };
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
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if t.bootstrap_progress().await.is_err() {
                slot(None);
                set("tor died; restarting".into());
                return;
            }
        }
    }

    fn tor_ready(&self) -> Result<Arc<tor::Tor>> {
        match &self.mode {
            Mode::Tor { tor, status } => {
                tor.read().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| {
                    anyhow!("not ready yet: {}", status.lock().unwrap_or_else(|e| e.into_inner()))
                })
            }
            Mode::Tcp { .. } => bail!("tor is off"),
        }
    }

    /// Our direct address (empty in Tor mode, where rooms have onions).
    pub fn advertised(&self) -> String {
        match &self.mode {
            Mode::Tcp { advertise } => advertise.clone(),
            Mode::Tor { .. } => String::new(),
        }
    }

    /// Short description for the status bar.
    pub fn label(&self) -> String {
        match &self.mode {
            Mode::Tcp { advertise } => format!("tcp {advertise}"),
            Mode::Tor { status, .. } => status.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }

    /// Address for a new room. `private`: only people holding the invite can
    /// connect (Tor only; browsers can't present the key, so not with --web).
    pub async fn room_endpoint(&self, private: bool) -> Result<Endpoint> {
        match &self.mode {
            Mode::Tcp { advertise } => Ok(Endpoint { addr: advertise.clone(), onion: None }),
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
                tokio::time::timeout(TCP_TIMEOUT, handshake(Box::new(stream), true))
                    .await
                    .context("handshake timed out")?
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

    pub async fn accept(listener: &TcpListener) -> Result<(TcpStream, IpAddr)> {
        let (stream, from) = listener.accept().await?;
        stream.set_nodelay(true)?;
        Ok((stream, from.ip().to_canonical()))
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
    /// handshake (see `pq::channel_keys`).
    pub secret: Locked<32>,
}

/// Both halves of a connection share the cipher states; each re-keys only
/// its own direction.
type Noise = Arc<std::sync::Mutex<snow::StatelessTransportState>>;

fn noise(n: &Noise) -> std::sync::MutexGuard<'_, snow::StatelessTransportState> {
    n.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct SecureReader {
    io: ReadHalf<Box<dyn Stream>>,
    noise: Noise,
    nonce: u64,
}

pub struct SecureWriter {
    io: WriteHalf<Box<dyn Stream>>,
    noise: Noise,
    nonce: u64,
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
    // A new key every time. Nobody relies on it (identities are proven by
    // signing the handshake hash), and one that stayed the same would let
    // anyone who meets us twice, under two aliases, tell we're one person.
    let key = Zeroizing::new(snow::Builder::new(NOISE_PARAMS.parse()?).generate_keypair()?.private);
    let builder =
        snow::Builder::new(NOISE_PARAMS.parse()?).prologue(NOISE_PROLOGUE).local_private_key(&key);
    let mut hs = if initiator { builder.build_initiator()? } else { builder.build_responder()? };
    let (mut r, mut w) = tokio::io::split(stream);
    let mut buf = Zeroizing::new(vec![0u8; MAX_NOISE_MSG]);
    let mut mine = Zeroizing::new([0u8; HANDSHAKE_SECRET_LEN]);
    OsRng.fill_bytes(&mut mine[..]);
    let mut theirs = Zeroizing::new([0u8; HANDSHAKE_SECRET_LEN]);
    // Initiator: an ephemeral ML-KEM key pair for this handshake only.
    let kem = initiator.then(KemKeyPair::generate);
    // Responder: the ciphertext it sends back in message 2.
    let mut kem_ct: Option<[u8; KEM_CT_LEN]> = None;
    let mut kem_ss: Option<Zeroizing<[u8; 32]>> = None;
    let unexpected = || anyhow!("unexpected handshake payload (peer runs another commx version?)");

    // XX: -> e ; <- e, ee, s, es ; -> s, se
    // 1: the initiator's ML-KEM public key, in the clear but bound into the
    //    transcript. 2: the responder's 32 random bytes + ML-KEM ciphertext,
    //    encrypted. 3: the initiator's 32 random bytes, encrypted.
    for step in 0..3 {
        let we_send = (step % 2 == 0) == initiator;
        if we_send {
            let mut payload = Zeroizing::new(Vec::new());
            match step {
                0 => payload.extend_from_slice(kem.as_ref().ok_or_else(unexpected)?.public_bytes()),
                1 => {
                    payload.extend_from_slice(&mine[..]);
                    payload.extend_from_slice(&kem_ct.ok_or_else(unexpected)?);
                }
                _ => payload.extend_from_slice(&mine[..]),
            }
            let n = hs.write_message(&payload, &mut buf)?;
            write_frame(&mut w, &buf[..n]).await?;
        } else {
            let msg = read_frame(&mut r).await?;
            let n = hs.read_message(&msg, &mut buf)?;
            match (step, n) {
                (0, HANDSHAKE_MSG1_PAYLOAD) => {
                    let (ct, ss) = pq::encapsulate(&buf[..n])
                        .ok_or_else(|| anyhow!("peer sent a bad ML-KEM key"))?;
                    kem_ct = Some(ct);
                    kem_ss = Some(ss);
                }
                (1, HANDSHAKE_MSG2_PAYLOAD) => {
                    theirs.copy_from_slice(&buf[..HANDSHAKE_SECRET_LEN]);
                    let kp = kem.as_ref().ok_or_else(unexpected)?;
                    kem_ss =
                        Some(kp.decapsulate(&buf[HANDSHAKE_SECRET_LEN..n]).ok_or_else(unexpected)?);
                }
                (2, HANDSHAKE_MSG3_PAYLOAD) => theirs.copy_from_slice(&buf[..n]),
                _ => return Err(unexpected()),
            }
        }
    }
    if !hs.is_handshake_finished() {
        bail!("noise handshake incomplete");
    }
    let handshake_hash = hs.get_handshake_hash().to_vec();
    let (resp, init) = if initiator { (&theirs, &mine) } else { (&mine, &theirs) };
    let kem_ss = kem_ss.ok_or_else(unexpected)?;
    let keys = pq::channel_keys(&handshake_hash, &resp[..], &init[..], &kem_ss);
    let secret = Locked::from_bytes(&keys.secret);
    let mut cipher = hs.into_stateless_transport_mode()?;
    // Replace Noise's X25519-only keys with the hybrid ones.
    cipher.rekey_manually(Some(&keys.i2r[..]), Some(&keys.r2i[..]));
    let noise: Noise = Arc::new(std::sync::Mutex::new(cipher));
    Ok(Conn {
        reader: SecureReader { io: r, noise: noise.clone(), nonce: 0 },
        writer: SecureWriter { io: w, noise, nonce: 0 },
        handshake_hash,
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
        let mut out = vec![0u8; plain.len() + TAG_LEN];
        let n = {
            let mut nz = noise(&self.noise);
            let n = nz
                .write_message(self.nonce, &plain, &mut out)
                .map_err(|e| SendError::Broken(e.into()))?;
            self.nonce += 1;
            if self.nonce.is_multiple_of(REKEY_EVERY) {
                nz.rekey_outgoing();
            }
            n
        };
        write_frame(&mut self.io, &out[..n]).await.map_err(SendError::Broken)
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
        let mut plain = Zeroizing::new(vec![0u8; frame.len()]);
        let n = {
            let mut nz = noise(&self.noise);
            let n = nz.read_message(self.nonce, &frame, &mut plain)?;
            self.nonce += 1;
            if self.nonce.is_multiple_of(REKEY_EVERY) {
                nz.rekey_incoming();
            }
            n
        };
        wire::decode(&plain[..n])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn pair() -> (Conn, Conn) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (x, y) = tokio::join!(handshake(Box::new(a), true), handshake(Box::new(b), false));
        (x.unwrap(), y.unwrap())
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
        let ka = snow::Builder::new(NOISE_PARAMS.parse().unwrap()).generate_keypair().unwrap();
        let classic = async move {
            let mut hs = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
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
        let ka = snow::Builder::new(NOISE_PARAMS.parse().unwrap()).generate_keypair().unwrap();
        // An old peer: no prologue, empty payloads.
        let old = async move {
            let mut hs = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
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
