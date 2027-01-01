//! Knocking over UDP, for routers and networks that don't let it through over
//! TCP, and QUIC on top, so that it carries a stream (CXN.md §5.9).
//!
//! QUIC only moves bytes here: our own link runs inside it, like inside a TCP
//! connection. Its certificates are made for one attempt, and each end knows
//! from the other what to expect, so nobody else can get in between.

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Connection, Endpoint, EndpointConfig, RecvStream, SendStream, TokioRuntime};
use rand::{rngs::OsRng, RngCore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

/// How often to knock.
const EVERY: Duration = Duration::from_millis(100);
/// Places the other end's knocks came from that we answer to.
const MAX_HEARD: usize = 4;
/// Routers forget a way that isn't used, some after 30 s.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Our tunnels notice a dead link themselves.
const IDLE: Duration = Duration::from_secs(90);
/// What's on its way to us. At 100 ms there and back that allows 40 MB/s.
const WINDOW: u32 = 4 << 20;
/// Datagrams that wait for their turn. Late ones are worth nothing.
const DATAGRAMS: usize = 64 * 1024;
/// For the last bytes to arrive.
const LINGER: Duration = Duration::from_secs(2);

/// What a knock looks like: one of these, then the word of whoever it's for.
/// Neither is anything that QUIC takes for its own.
const HERE: u8 = 1;
/// The same, and we've heard you.
const HEARD: u8 = 2;
type Word = [u8; 15];

/// What the other end has to know about us to let us in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Card {
    /// BLAKE3 of our certificate.
    cert: [u8; 32],
    word: Word,
}

/// Ours, for one attempt.
pub(crate) struct Pass {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    word: Word,
}

impl Pass {
    pub fn new() -> Option<Self> {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key = rcgen::KeyPair::generate().ok()?;
        let cert = params.self_signed(&key).ok()?.der().clone();
        let mut word = [0; 15];
        OsRng.fill_bytes(&mut word);
        Some(Self { cert, key: PrivateKeyDer::Pkcs8(key.serialize_der().into()), word })
    }

    pub fn card(&self) -> Card {
        Card { cert: *blake3::hash(&self.cert).as_bytes(), word: self.word }
    }
}

/// A UDP port to knock from.
#[derive(Debug)]
pub(crate) struct Hole {
    sock: UdpSocket,
    /// Where it's seen from outside.
    pub seen: SocketAddr,
}

impl Hole {
    /// At an address that's the same outside.
    pub async fn at(ip: IpAddr) -> Option<Self> {
        let sock = UdpSocket::bind((ip, 0)).await.ok()?;
        let seen = sock.local_addr().ok()?;
        Some(Self { sock, seen })
    }

    /// For IPv4, where a router gives us another address. `server` can tell us
    /// which, and the port. Without an answer, `known` is the address, and the
    /// port probably stays the same.
    pub async fn behind_router(server: Option<&str>, known: Option<Ipv4Addr>) -> Option<Self> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
        let told = match server {
            Some(s) => super::stun::ask(&sock, s).await,
            None => None,
        };
        let port = sock.local_addr().ok()?.port();
        let seen = told.map(SocketAddr::V4).or(known.map(|ip| (ip, port).into()))?;
        Some(Self { sock, seen })
    }

    /// Meet whoever is at `to`, who does the same. One of the two asks for the
    /// connection. Their router may have picked another port than they think,
    /// so we go by where their knocks come from, if that's `ok`. Never gives
    /// up.
    pub async fn meet(
        self,
        ours: &Pass,
        theirs: &Card,
        to: SocketAddr,
        asks: bool,
        ok: impl Fn(&SocketAddr) -> bool,
    ) -> Option<Stream> {
        let config = Setup::new(ours, theirs)?;
        let knock = |kind: u8| [&[kind][..], &theirs.word].concat();
        let (here, heard_you) = (knock(HERE), knock(HEARD));
        let mut heard: Vec<SocketAddr> = Vec::new();
        let mut buf = [0u8; 64];
        let mut beat = tokio::time::interval(EVERY);
        let found = loop {
            tokio::select! {
                _ = beat.tick() => {
                    let _ = self.sock.send_to(&here, to).await;
                    for at in &heard {
                        let _ = self.sock.send_to(&heard_you, at).await;
                    }
                }
                got = self.sock.recv_from(&mut buf) => {
                    // Something on the way says that nobody is there (yet).
                    let Ok((n, from)) = got else { continue };
                    let Some((kind, word)) = buf[..n].split_first() else { continue };
                    if word != ours.word || ![HERE, HEARD].contains(kind) || !ok(&from) {
                        continue;
                    }
                    if !heard.contains(&from) && heard.len() < MAX_HEARD {
                        heard.push(from);
                    }
                    // Whoever asks has to know that it works both ways. The
                    // other one finds out by being asked.
                    if *kind == HEARD || !asks {
                        break from;
                    }
                }
            }
        };
        let sock = self.sock.into_std().ok()?;
        let still = UdpSocket::from_std(sock.try_clone().ok()?).ok()?;
        let Setup { endpoint, server, client } = config;
        let server = (!asks).then_some(server);
        let ep = Endpoint::new(endpoint, server, sock, Arc::new(TokioRuntime)).ok()?;
        if asks {
            loop {
                // An address instead of a name, so that none is sent.
                let conn = ep.connect_with(client.clone(), found, "0.0.0.0").ok()?.await;
                if let Ok(conn) = conn {
                    let (send, recv) = conn.open_bi().await.ok()?;
                    return Some(Stream { send: Some(send), recv, conn, ep });
                }
                tokio::time::sleep(EVERY).await;
            }
        }
        // They may not have heard that we've heard them.
        let keep_saying = async {
            loop {
                let _ = still.send_to(&heard_you, found).await;
                let _ = still.send_to(&here, to).await;
                tokio::time::sleep(EVERY).await;
            }
        };
        let come = async {
            loop {
                let Ok(conn) = ep.accept().await?.await else { continue };
                if let Ok((send, recv)) = conn.accept_bi().await {
                    return Some(Stream { send: Some(send), recv, conn, ep: ep.clone() });
                }
            }
        };
        tokio::select! {
            s = come => s,
            () = keep_saying => None,
        }
    }
}

/// How QUIC is used.
struct Setup {
    endpoint: EndpointConfig,
    server: quinn::ServerConfig,
    client: quinn::ClientConfig,
}

impl Setup {
    fn new(ours: &Pass, theirs: &Card) -> Option<Self> {
        // rustls would rather have aws-lc, for its post-quantum key exchange. This
        // TLS only keeps strangers from getting in the way; what protects us is
        // our own link inside it, which has ML-KEM.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let only = Arc::new(Only { cert: theirs.cert, provider: provider.clone() });
        let (certs, v13) = (|| vec![ours.cert.clone()], &[&rustls::version::TLS13][..]);
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(v13)
            .ok()?
            .dangerous()
            .with_custom_certificate_verifier(only.clone())
            .with_client_auth_cert(certs(), ours.key.clone_key())
            .ok()?;
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(v13)
            .ok()?
            .with_client_cert_verifier(only)
            .with_single_cert(certs(), ours.key.clone_key())
            .ok()?;

        let mut t = quinn::TransportConfig::default();
        t.max_concurrent_bidi_streams(1u32.into());
        t.max_concurrent_uni_streams(0u32.into());
        t.stream_receive_window(WINDOW.into());
        t.receive_window((2 * WINDOW).into());
        t.send_window(2 * WINDOW as u64);
        t.keep_alive_interval(Some(KEEP_ALIVE));
        t.max_idle_timeout(Some(IDLE.try_into().ok()?));
        // We've just heard them, so it's no use to start with the usual guess.
        t.initial_rtt(EVERY);
        t.datagram_send_buffer_size(DATAGRAMS);
        // It would show everyone on the way how far apart we are.
        t.allow_spin(false);
        let t = Arc::new(t);

        let server = QuicServerConfig::try_from(server).ok()?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(server));
        server.transport_config(t.clone());
        // One is all we want. They don't get to move somewhere else, either.
        server.max_incoming(2).migration(false);
        let client = QuicClientConfig::try_from(client).ok()?;
        let mut client = quinn::ClientConfig::new(Arc::new(client));
        client.transport_config(t);
        let mut endpoint = EndpointConfig::default();
        // Or late knocks could be taken for QUIC.
        endpoint.grease_quic_bit(false);
        Some(Self { endpoint, server, client })
    }
}

/// Takes the one certificate we were told about, from either end.
#[derive(Debug)]
struct Only {
    cert: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl Only {
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), Error> {
        match *blake3::hash(cert).as_bytes() == self.cert {
            true => Ok(()),
            false => Err(CertificateError::ApplicationVerificationFailure.into()),
        }
    }

    fn signed(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let known = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, known)
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }

    fn never() -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("only TLS 1.3".into()))
    }
}

impl ServerCertVerifier for Only {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(cert).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Self::never()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signed(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for Only {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(cert).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Self::never()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signed(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

/// The one stream of a connection, and all that belongs to it.
#[derive(Debug)]
pub(crate) struct Stream {
    /// Always there, until it's dropped.
    send: Option<SendStream>,
    recv: RecvStream,
    conn: Connection,
    ep: Endpoint,
}

impl Stream {
    /// For datagrams beside the stream.
    pub fn beside(&self) -> Connection {
        self.conn.clone()
    }

    fn send(self: Pin<&mut Self>) -> Pin<&mut SendStream> {
        Pin::new(self.get_mut().send.as_mut().expect("there until it's dropped"))
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.get_mut().recv), cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(self.send(), cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(self.send(), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(self.send(), cx)
    }
}

impl Drop for Stream {
    /// A TCP socket sees to it itself that the last bytes arrive.
    fn drop(&mut self) {
        let (send, conn, ep) = (self.send.take(), self.conn.clone(), self.ep.clone());
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        rt.spawn(async move {
            if let Some(mut send) = send {
                let _ = send.finish();
                let _ = tokio::time::timeout(LINGER, send.stopped()).await;
            }
            conn.close(0u32.into(), b"");
            let _ = tokio::time::timeout(LINGER, ep.wait_idle()).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{sleep, timeout};

    const HOME: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    struct End {
        hole: Hole,
        pass: Pass,
    }

    async fn end() -> End {
        End { hole: Hole::at(HOME).await.unwrap(), pass: Pass::new().unwrap() }
    }

    /// Each knocks where it's told to. Whoever asks says hi, or the other one
    /// wouldn't hear of it.
    async fn meet(
        (a, to_b, card_b): (End, SocketAddr, Card),
        (b, to_a, card_a): (End, SocketAddr, Card),
    ) -> Option<(Stream, Stream)> {
        let asks = async {
            let mut s = a.hole.meet(&a.pass, &card_b, to_b, true, |_| true).await?;
            s.write_all(b"hi").await.ok()?;
            Some(s)
        };
        let asked = async {
            let mut s = b.hole.meet(&b.pass, &card_a, to_a, false, |_| true).await?;
            let mut hi = [0; 2];
            s.read_exact(&mut hi).await.ok()?;
            (hi == *b"hi").then_some(s)
        };
        let both = async { tokio::join!(asks, asked) };
        let (a, b) = timeout(Duration::from_secs(5), both).await.ok()?;
        a.zip(b)
    }

    async fn met() -> (Stream, Stream) {
        let (a, b) = (end().await, end().await);
        let (to_a, to_b, card_a, card_b) = (a.hole.seen, b.hole.seen, a.pass.card(), b.pass.card());
        meet((a, to_b, card_b), (b, to_a, card_a)).await.unwrap()
    }

    /// Something on the way that gives `inside` another port, as a router
    /// does. Lets packets through to `inside` only if `back`.
    async fn router(inside: SocketAddr, outside: SocketAddr, back: bool) -> SocketAddr {
        let (to_in, to_out) =
            (UdpSocket::bind((HOME, 0)).await.unwrap(), UdpSocket::bind((HOME, 0)).await.unwrap());
        let (gate, seen) = (to_in.local_addr().unwrap(), to_out.local_addr().unwrap());
        assert_ne!(gate, seen);
        tokio::spawn(async move {
            let (mut b1, mut b2) = ([0; 2000], [0; 2000]);
            loop {
                tokio::select! {
                    Ok((n, from)) = to_in.recv_from(&mut b1) => {
                        assert_eq!(from, inside);
                        let _ = to_out.send_to(&b1[..n], outside).await;
                    }
                    Ok((n, _)) = to_out.recv_from(&mut b2), if back => {
                        let _ = to_in.send_to(&b2[..n], inside).await;
                    }
                }
            }
        });
        gate
    }

    #[tokio::test]
    async fn two_who_knock_get_a_stream() {
        let (mut a, mut b) = met().await;
        assert_eq!((a.conn.remote_address().ip(), b.conn.remote_address().ip()), (HOME, HOME));
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let there = async {
            a.write_all(&data).await.unwrap();
            a.shutdown().await.unwrap();
            let mut back = Vec::new();
            a.read_to_end(&mut back).await.unwrap();
            back
        };
        let and_back = async {
            let mut got = Vec::new();
            b.read_to_end(&mut got).await.unwrap();
            b.write_all(&got).await.unwrap();
            b.shutdown().await.unwrap();
        };
        let (back, ()) = tokio::join!(there, and_back);
        assert!(back == data);
    }

    #[tokio::test]
    async fn the_last_bytes_arrive_though_we_hang_up() {
        let (mut a, mut b) = met().await;
        let data = vec![7; 200_000];
        a.write_all(&data).await.unwrap();
        drop(a);
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert!(got == data);
        // And it's noticed that they're gone.
        let gone = async { while b.write_all(&[0; 1000]).await.is_ok() {} };
        timeout(Duration::from_secs(5), gone).await.unwrap();
    }

    #[tokio::test]
    async fn neither_has_to_be_first() {
        for late in [true, false] {
            let (a, b) = (end().await, end().await);
            let (to_a, to_b) = (a.hole.seen, b.hole.seen);
            let (card_a, card_b) = (a.pass.card(), b.pass.card());
            let wait = |yes: bool| sleep(Duration::from_millis(if yes { 700 } else { 0 }));
            let asks = async {
                wait(late).await;
                let mut s = a.hole.meet(&a.pass, &card_b, to_b, true, |_| true).await.unwrap();
                s.write_all(b"hi").await.unwrap();
                s
            };
            let asked = async {
                wait(!late).await;
                b.hole.meet(&b.pass, &card_a, to_a, false, |_| true).await.unwrap()
            };
            let both = async { tokio::join!(asks, asked) };
            timeout(Duration::from_secs(5), both).await.expect("they missed each other");
        }
    }

    #[tokio::test]
    async fn another_port_than_we_thought_is_fine() {
        for asker in [true, false] {
            let (a, b) = (end().await, end().await);
            let (card_a, card_b) = (a.pass.card(), b.pass.card());
            let (to_a, to_b) = (a.hole.seen, b.hole.seen);
            // Nobody's there.
            let wrong = end().await.hole.seen;
            let (a, b) = if asker {
                ((a, router(to_a, to_b, true).await, card_b), (b, wrong, card_a))
            } else {
                ((a, wrong, card_b), (b, router(to_b, to_a, true).await, card_a))
            };
            assert!(meet(a, b).await.is_some(), "{asker}");
        }
    }

    #[tokio::test]
    async fn a_way_that_only_goes_one_way_is_none() {
        for asker in [true, false] {
            let (a, b) = (end().await, end().await);
            let (card_a, card_b) = (a.pass.card(), b.pass.card());
            let (to_a, to_b) = (a.hole.seen, b.hole.seen);
            let wrong = end().await.hole.seen;
            let (a, b) = if asker {
                ((a, router(to_a, to_b, false).await, card_b), (b, wrong, card_a))
            } else {
                ((a, wrong, card_b), (b, router(to_b, to_a, false).await, card_a))
            };
            assert!(meet(a, b).await.is_none(), "{asker}");
        }
    }

    #[tokio::test]
    async fn nobody_else_gets_in() {
        let (a, b, eve) = (end().await, end().await, Pass::new().unwrap());
        let (to_a, to_b) = (a.hole.seen, b.hole.seen);
        // Somebody who knows the words, from having watched, but not the key.
        for wrong_end in [true, false] {
            let (a, b) = (end().await, end().await);
            let (mut card_a, mut card_b) = (a.pass.card(), b.pass.card());
            if wrong_end {
                card_a.cert = eve.card().cert;
            } else {
                card_b.cert = eve.card().cert;
            }
            let (to_a, to_b) = (a.hole.seen, b.hole.seen);
            assert!(meet((a, to_b, card_b), (b, to_a, card_a)).await.is_none());
        }
        // The right one, but from where we wouldn't go.
        let (c, d) = (end().await, end().await);
        let (to_c, to_d, card_c, card_d) = (c.hole.seen, d.hole.seen, c.pass.card(), d.pass.card());
        let both = async {
            tokio::select! {
                s = c.hole.meet(&c.pass, &card_d, to_d, true, |a| *a != to_d) => s,
                s = d.hole.meet(&d.pass, &card_c, to_c, false, |_| true) => s,
            }
        };
        assert!(timeout(Duration::from_secs(1), both).await.is_err());
        // Somebody who only knows where we are, and gets no answer.
        let card_b = b.pass.card();
        let stranger = UdpSocket::bind((HOME, 0)).await.unwrap();
        let answers = Arc::new(AtomicU32::new(0));
        let asks = async { a.hole.meet(&a.pass, &card_b, to_b, true, |_| true).await };
        let pester = async {
            let mut buf = [0; 100];
            for i in 0..50u8 {
                let mut junk = vec![i % 4; (i % 20) as usize];
                junk.resize(junk.len().max(i as usize % 17), i);
                let _ = stranger.send_to(&junk, to_a).await;
                if timeout(Duration::from_millis(10), stranger.recv_from(&mut buf)).await.is_ok() {
                    answers.fetch_add(1, Ordering::Relaxed);
                }
            }
        };
        tokio::select! {
            s = asks => panic!("{s:?}"),
            () = pester => {}
        }
        assert_eq!(answers.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn datagrams_go_beside_it() {
        let (a, b) = met().await;
        let (da, db) = (a.beside(), b.beside());
        da.send_datagram(vec![5; 900].into()).unwrap();
        let got = timeout(Duration::from_secs(2), db.read_datagram()).await.unwrap().unwrap();
        assert_eq!(got, vec![5; 900]);
        drop((a, b));
    }
}
