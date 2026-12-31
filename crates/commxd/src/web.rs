//! Browser members (`commxd --web <dir>`).
//!
//! The peer port also answers plain HTTP: it serves the web client (a fixed
//! whitelist of files from `<dir>`, nothing else) and upgrades `/ws` to a
//! WebSocket. The WebSocket is bridged into a byte stream, so a browser
//! member then goes through exactly the same Noise handshake, join, chain and
//! kill-switch code as any other peer. Nothing here is trusted: the browser
//! still has to present a valid invite inside the encrypted channel.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const HEAD_LIMIT: usize = 8 * 1024;
/// Our own client sends at most 64 KiB at a time.
const MAX_WS_PAYLOAD: u64 = 256 * 1024;
/// RFC 6455: control frames (ping, pong, close) carry at most this.
const MAX_WS_CONTROL: u64 = 125;
/// Longest wait for the other end to take what we send.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The only files ever served, and their types.
const FILES: &[(&str, &str, &str)] = &[
    ("/", "index.html", "text/html; charset=utf-8"),
    ("/index.html", "index.html", "text/html; charset=utf-8"),
    ("/app.js", "app.js", "text/javascript; charset=utf-8"),
    ("/audio.js", "audio.js", "text/javascript; charset=utf-8"),
    ("/style.css", "style.css", "text/css; charset=utf-8"),
    ("/commx_web.js", "commx_web.js", "text/javascript; charset=utf-8"),
    ("/commx_web_bg.wasm", "commx_web_bg.wasm", "application/wasm"),
];

const SECURITY_HEADERS: &str = "Referrer-Policy: no-referrer\r\n\
X-Content-Type-Options: nosniff\r\n\
Cross-Origin-Opener-Policy: same-origin\r\n\
Cross-Origin-Resource-Policy: same-origin\r\n\
Permissions-Policy: camera=(), microphone=(self), geolocation=()\r\n\
Cache-Control: no-store\r\n";

/// The browser client, as configured by `--web`, `--web-tls` and `--web-http`.
pub struct WebServe {
    pub dir: PathBuf,
    /// `host[:port]` we tell people to use.
    pub host: String,
    /// HTTPS with a self-signed certificate made at startup (RAM only).
    pub tls: Option<Tls>,
}

pub struct Tls {
    #[cfg(feature = "web-tls")]
    pub acceptor: tokio_rustls::TlsAcceptor,
    /// SHA-256 of the certificate, `AA:BB:...`: what browsers show under
    /// "certificate details", so friends can check they reached the real node.
    pub fingerprint: String,
}

impl Tls {
    /// Fresh key and certificate for this run. Never written anywhere.
    #[cfg(feature = "web-tls")]
    pub fn generate(host: &str) -> Result<Self> {
        // rustls prefers aws-lc for its post-quantum key exchange. This TLS only
        // satisfies browsers; what protects a room is our own channel inside
        // it, which has ML-KEM.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let name =
            host.rsplit_once(':').map_or(host, |(h, _)| h).trim_matches(['[', ']']).to_string();
        let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
        let ck = rcgen::generate_simple_self_signed(names)
            .map_err(|e| anyhow::anyhow!("tls cert: {e}"))?;
        let der = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls config: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .map_err(|e| anyhow::anyhow!("tls config: {e}"))?;
        use sha2::Digest;
        let fingerprint = sha2::Sha256::digest(der.as_ref())
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        Ok(Self {
            acceptor: tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)),
            fingerprint,
        })
    }

    #[cfg(not(feature = "web-tls"))]
    pub fn generate(_host: &str) -> Result<Self> {
        bail!("this build of commxd has no TLS support, so it needs --web-http")
    }
}

pub enum Sniff {
    Http,
    Tls,
    /// Anything else: a peer's Noise handshake.
    Peer,
}

/// What does this connection start with? Peer frames start with a 4-byte
/// big-endian length (first byte 0), TLS with 0x16, HTTP with a method.
pub async fn sniff(stream: &TcpStream) -> Sniff {
    let mut b = [0u8; 4];
    match tokio::time::timeout(HTTP_TIMEOUT, stream.peek(&mut b)).await {
        Ok(Ok(4)) if &b == b"GET " => Sniff::Http,
        Ok(Ok(n)) if n >= 1 && b[0] == 0x16 => Sniff::Tls,
        _ => Sniff::Peer,
    }
}

/// A browser connection (plain or TLS). Returns a byte stream if it became a
/// WebSocket, to be handed to the normal peer code.
pub async fn serve(
    stream: TcpStream,
    kind: Sniff,
    web: &WebServe,
) -> Result<Option<tokio::io::DuplexStream>> {
    match (kind, &web.tls) {
        #[cfg(feature = "web-tls")]
        (Sniff::Tls, Some(tls)) => {
            let s = tokio::time::timeout(HTTP_TIMEOUT, tls.acceptor.accept(stream))
                .await
                .context("slow tls")??;
            accept(s, web, true).await
        }
        (Sniff::Http, Some(_)) => {
            redirect_to_https(stream).await?;
            Ok(None)
        }
        (Sniff::Http, None) => accept(stream, web, false).await,
        _ => Ok(None),
    }
}

/// With HTTPS on, plain http only points there (the fragment survives).
async fn redirect_to_https(mut stream: TcpStream) -> Result<()> {
    let req = tokio::time::timeout(HTTP_TIMEOUT, read_head(&mut stream))
        .await
        .context("slow request")??;
    let path = req.path.split(['?', '#']).next().unwrap_or("/");
    let path = if FILES.iter().any(|(p, ..)| *p == path) { path } else { "/" };
    match req.host.as_deref().filter(|h| plain_host(h)) {
        Some(h) => {
            let head = format!(
                "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://{h}{path}\r\nContent-Length: 0\r\n{SECURITY_HEADERS}Connection: close\r\n\r\n"
            );
            let sent = stream.write_all(head.as_bytes());
            tokio::time::timeout(WRITE_TIMEOUT, sent).await.context("slow reader")??;
        }
        None => respond(&mut stream, None, "400 Bad Request", "text/plain", b"use https").await?,
    }
    Ok(())
}

struct Request {
    path: String,
    host: Option<String>,
    origin: Option<String>,
    ws_key: Option<String>,
    upgrade: bool,
}

async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Request> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= HEAD_LIMIT {
            bail!("request head too large");
        }
        if stream.read(&mut byte).await? == 0 {
            bail!("closed");
        }
        head.push(byte[0]);
    }
    let text = std::str::from_utf8(&head).context("non-utf8 request")?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    if method != "GET" {
        bail!("method not allowed");
    }
    let mut req =
        Request { path: path.to_string(), host: None, origin: None, ws_key: None, upgrade: false };
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "host" => req.host = Some(v.to_string()),
            "origin" => req.origin = Some(v.to_string()),
            "sec-websocket-key" => req.ws_key = Some(v.to_string()),
            "upgrade" => req.upgrade = v.eq_ignore_ascii_case("websocket"),
            _ => {}
        }
    }
    Ok(req)
}

/// Is this a plain `host[:port]` (no spaces, quotes or `;`), safe to put in a header?
fn plain_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 255
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
}

/// `connect-src 'self'` should cover our own `ws://`, but Safari (WebKit bug
/// 201591) doesn't apply it to WebSockets, so name the exact origin too.
fn csp(host: Option<&str>) -> String {
    let ws = match host {
        Some(h) if plain_host(h) => format!(" ws://{h} wss://{h}"),
        _ => String::new(),
    };
    format!(
        "Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
connect-src 'self'{ws}; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n"
    )
}

async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    host: Option<&str>,
    status: &str,
    ctype: &str,
    body: &[u8],
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{}{SECURITY_HEADERS}Connection: close\r\n\r\n",
        body.len(),
        csp(host)
    );
    // Someone who never reads the reply doesn't get to keep the connection.
    tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    })
    .await
    .context("slow reader")??;
    Ok(())
}

/// `host` of `host[:port]`, brackets removed.
fn host_part(h: &str) -> &str {
    match h.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => h.rsplit_once(':').map_or(h, |(h, _)| h),
    }
}

/// Is this a name for us that a stranger's DNS can't make up? A website could
/// point its own name at our address, and its visitors' browsers would then
/// treat us as part of that site. Addresses, onions, `localhost` and the name
/// the user advertises are safe.
fn our_name(host: Option<&str>, advertised: &str) -> bool {
    let Some(h) = host.map(host_part) else { return false };
    h.parse::<std::net::IpAddr>().is_ok()
        || h.eq_ignore_ascii_case("localhost")
        || h.to_ascii_lowercase().ends_with(".onion")
        || (!h.is_empty() && h.eq_ignore_ascii_case(host_part(advertised)))
}

/// Same-origin check for the WebSocket upgrade: another website can't make a
/// visitor's browser talk to this node.
fn same_origin(req: &Request, https: bool) -> bool {
    let scheme = if https { "https://" } else { "http://" };
    match (&req.origin, &req.host) {
        (Some(o), Some(h)) => o.strip_prefix(scheme) == Some(h.as_str()),
        _ => false,
    }
}

fn ws_accept(key: &str) -> String {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(WS_GUID.as_bytes());
    data_encoding::BASE64.encode(&h.finalize())
}

/// Handle an HTTP connection. Returns a byte stream if it became a WebSocket
/// (to be handed to the normal peer code), or None if a file was served.
async fn accept<S>(
    mut stream: S,
    web: &WebServe,
    https: bool,
) -> Result<Option<tokio::io::DuplexStream>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dir = &web.dir;
    let req = tokio::time::timeout(HTTP_TIMEOUT, read_head(&mut stream))
        .await
        .context("slow request")??;
    let path = req.path.split(['?', '#']).next().unwrap_or("");
    let host = req.host.as_deref();
    if !our_name(host, &web.host) {
        let msg = b"unknown host name; start commxd with --advertise <name>:<port>";
        respond(&mut stream, None, "421 Misdirected Request", "text/plain", msg).await?;
        return Ok(None);
    }
    if path == "/ws" {
        let (true, Some(key), true) =
            (req.upgrade, req.ws_key.as_deref(), same_origin(&req, https))
        else {
            respond(&mut stream, host, "403 Forbidden", "text/plain", b"forbidden").await?;
            return Ok(None);
        };
        let head = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            ws_accept(key)
        );
        stream.write_all(head.as_bytes()).await?;
        return Ok(Some(bridge(stream)));
    }
    match FILES.iter().find(|(p, ..)| *p == path) {
        Some((_, file, ctype)) => match tokio::fs::read(dir.join(file)).await {
            Ok(body) => respond(&mut stream, host, "200 OK", ctype, &body).await?,
            Err(_) => {
                respond(
                    &mut stream,
                    host,
                    "404 Not Found",
                    "text/plain",
                    b"web client not installed",
                )
                .await?
            }
        },
        None => respond(&mut stream, host, "404 Not Found", "text/plain", b"not found").await?,
    }
    Ok(None)
}

/// Bridge WebSocket binary messages <-> a plain byte stream. One task for both
/// directions, so when either end stops, all of it is gone.
fn bridge<S>(stream: S) -> tokio::io::DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let (mut net_r, mut net_w) = tokio::io::split(stream);
        let (mut pipe_r, mut pipe_w) = tokio::io::split(ours);
        // Bounded: whoever sends pings and doesn't read the pongs is made to
        // wait, not remembered.
        let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        let inbound = async {
            while let Ok(Some((op, payload))) = read_frame(&mut net_r).await {
                let ok = match op {
                    0x0 | 0x2 => pipe_w.write_all(&payload).await.is_ok(),
                    0x9 => pong_tx.send(payload).await.is_ok(),
                    0x8 => false,
                    _ => true, // text, pong: ignored
                };
                if !ok {
                    break;
                }
            }
        };
        let outbound = async {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let (op, body) = tokio::select! {
                    n = pipe_r.read(&mut buf) => match n {
                        Ok(0) | Err(_) => break,
                        Ok(n) => (0x2, &buf[..n]),
                    },
                    Some(p) = pong_rx.recv() => {
                        buf[..p.len()].copy_from_slice(&p);
                        (0xA, &buf[..p.len()])
                    }
                };
                let sent = tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut net_w, op, body));
                if !matches!(sent.await, Ok(Ok(()))) {
                    break;
                }
            }
        };
        tokio::select! {
            _ = inbound => {}
            _ = outbound => {}
        }
        let bye = async {
            let _ = write_frame(&mut net_w, 0x8, &[]).await;
            let _ = net_w.shutdown().await;
        };
        let _ = tokio::time::timeout(Duration::from_secs(1), bye).await;
    });
    theirs
}

/// One client frame (always masked). Returns (opcode, unmasked payload).
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    let mut h = [0u8; 2];
    if r.read_exact(&mut h).await.is_err() {
        return Ok(None);
    }
    let op = h[0] & 0x0f;
    if h[1] & 0x80 == 0 {
        bail!("unmasked client frame");
    }
    let len = match h[1] & 0x7f {
        126 => r.read_u16().await? as u64,
        127 => r.read_u64().await?,
        n => n as u64,
    };
    if len > if op >= 0x8 { MAX_WS_CONTROL } else { MAX_WS_PAYLOAD } {
        bail!("frame too large");
    }
    let mut mask = [0u8; 4];
    r.read_exact(&mut mask).await?;
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok(Some((op, payload)))
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, op: u8, payload: &[u8]) -> Result<()> {
    let mut h = vec![0x80 | op];
    match payload.len() {
        n if n < 126 => h.push(n as u8),
        n if n <= u16::MAX as usize => {
            h.push(126);
            h.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            h.push(127);
            h.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    w.write_all(&h).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_accept_key_matches_rfc6455_example() {
        assert_eq!(ws_accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn csp_names_own_websocket_origin_only_for_plain_hosts() {
        assert!(csp(Some("192.168.1.19:4700"))
            .contains("connect-src 'self' ws://192.168.1.19:4700 wss://192.168.1.19:4700;"));
        assert!(csp(Some("[::1]:4700")).contains("ws://[::1]:4700"));
        for evil in ["a; script-src *", "a b", "a'b", "x\r\nSet-Cookie: y", ""] {
            assert!(csp(Some(evil)).contains("connect-src 'self';"), "{evil:?}");
        }
        assert!(csp(None).contains("connect-src 'self';"));
    }

    #[test]
    fn only_names_nobody_else_controls_reach_us() {
        let adv = "node.example:4700";
        for ok in [
            "10.0.0.5:4700",
            "[::1]:4700",
            "localhost:1",
            "node.example",
            "NODE.example:9",
            "abc.onion",
        ] {
            assert!(our_name(Some(ok), adv), "{ok}");
        }
        for bad in ["evil.example:4700", "", "node.example.evil.org", "10.0.0.5.evil.org"] {
            assert!(!our_name(Some(bad), adv), "{bad}");
        }
        assert!(!our_name(None, adv) && !our_name(Some(""), ""));
    }

    /// A masked client frame.
    fn client_frame(op: u8, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0x80 | op];
        match body.len() {
            n if n < 126 => f.push(0x80 | n as u8),
            n => {
                f.push(0x80 | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        f.extend_from_slice(&[0; 4]);
        f.extend_from_slice(body);
        f
    }

    #[tokio::test]
    async fn bridge_carries_bytes_and_ends_with_either_side() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let mut peer = bridge(server);
        client.write_all(&client_frame(0x2, b"hello")).await.unwrap();
        client.write_all(&client_frame(0x9, b"hi")).await.unwrap();
        let mut b = [0u8; 5];
        peer.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, &[0x8A, 2, b'h', b'i']);
        // An oversized ping ends it, on both sides.
        client.write_all(&client_frame(0x9, &[0; 200])).await.unwrap();
        assert_eq!(peer.read(&mut b).await.unwrap(), 0);

        let (mut client, server) = tokio::io::duplex(1 << 16);
        drop(bridge(server));
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, [0x88, 0], "closes when the peer code is done");
    }

    #[tokio::test]
    async fn a_ping_flood_from_someone_who_never_reads_costs_nothing() {
        let (mut client, server) = tokio::io::duplex(256);
        let _peer = bridge(server);
        // Every one of these used to queue a pong. Now we just stop reading.
        let flood = async {
            for _ in 0..100_000 {
                client.write_all(&client_frame(0x9, &[7; 125])).await.unwrap();
            }
        };
        assert!(tokio::time::timeout(Duration::from_millis(300), flood).await.is_err());
    }

    #[test]
    fn origin_must_match_host() {
        let req = |o: Option<&str>, h: Option<&str>| Request {
            path: "/ws".into(),
            host: h.map(Into::into),
            origin: o.map(Into::into),
            ws_key: None,
            upgrade: true,
        };
        assert!(same_origin(&req(Some("http://10.0.0.5:4700"), Some("10.0.0.5:4700")), false));
        assert!(same_origin(&req(Some("https://10.0.0.5:4700"), Some("10.0.0.5:4700")), true));
        // An http page can't drive the https endpoint, nor the reverse.
        assert!(!same_origin(&req(Some("http://10.0.0.5:4700"), Some("10.0.0.5:4700")), true));
        assert!(!same_origin(&req(Some("https://10.0.0.5:4700"), Some("10.0.0.5:4700")), false));
        assert!(!same_origin(&req(Some("http://evil.example"), Some("10.0.0.5:4700")), false));
        assert!(!same_origin(&req(None, Some("10.0.0.5:4700")), false));
    }
}
