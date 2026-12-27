//! What a locked browser talks to (CXN.md §8.1): an HTTP proxy that knows the
//! websites of members, and nothing else.
//!
//! A website at port 8080 of `bob.lounge` is `http://bob--lounge.localhost:8080/`
//! in there. Browsers trust names ending in `.localhost` like HTTPS, since
//! that never leaves the machine. Here it goes to us and through the tunnel.
//!
//! Requests that aren't meant for a proxy are refused. So a page in the user's
//! ordinary browser can't get anywhere by guessing our port: it can only send
//! the ordinary kind.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{copy, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{bind, is_ours, join, serve, Running};
use crate::api::Node;
use crate::tunnel::{Gone, Stream};

/// Cookies make them long.
const MAX_HEAD: usize = 64 * 1024;
const PATIENCE: Duration = Duration::from_secs(30);
/// Where the browser starts. It leads to the site, whose name stays off the
/// command line that way.
const START: &str = "cxn.localhost";

/// A running proxy. It stops when this is dropped.
pub struct Web {
    addr: SocketAddr,
    _task: Running,
}

impl Web {
    /// `site`: `bob--lounge.localhost:8080`.
    pub(crate) async fn start(node: Node, site: String) -> io::Result<Self> {
        let l = bind(0).await?;
        let addr = l.local_addr()?;
        let task = tokio::spawn(serve(l, move |s| {
            let (node, site) = (node.clone(), site.clone());
            async move {
                // Even if other users may use everything else: this one is
                // for a browser of ours.
                if is_ours(&s).await {
                    let _ = one(&node, s, &site).await;
                }
            }
        }));
        Ok(Self { addr, _task: Running(task.abort_handle()) })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The address to open.
    pub fn start_page(&self) -> String {
        format!("http://{START}/")
    }
}

/// The name of a member's website in the browser. One label, because browsers
/// let sites below a common parent share cookies.
pub(crate) fn site(host: &str, port: u16) -> String {
    let host = host.strip_suffix(".cxn").unwrap_or(host).replacen('.', "--", 1);
    format!("{host}.localhost:{port}")
}

/// The other way around: what `Node::resolve` understands.
fn member_host(site: &str) -> Option<String> {
    let label = site.strip_suffix(".localhost").filter(|l| !l.contains('.'))?;
    Some(match label.rsplit_once("--") {
        Some((alias, network)) => format!("{alias}.{network}"),
        None => format!("{label}.cxn"),
    })
}

/// The first line and the headers of a request or an answer.
#[derive(Debug, PartialEq)]
struct Head {
    first: String,
    headers: Vec<(String, String)>,
}

impl Head {
    /// Strict: whatever we'd read differently than the browser does is an
    /// opening for a site to speak in another one's name.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(bytes)
            .map(str::to_string)
            // Old servers send Latin-1.
            .unwrap_or_else(|_| bytes.iter().map(|b| *b as char).collect());
        let mut lines = text.strip_suffix("\r\n\r\n")?.split("\r\n");
        let first = lines.next()?.to_string();
        let ok = |s: &str| !s.chars().any(|c| c.is_control() && c != '\t');
        if !ok(&first) {
            return None;
        }
        let mut headers = Vec::new();
        for l in lines {
            let (name, value) = l.split_once(':')?;
            let token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
            if name.is_empty() || !name.bytes().all(token) || !ok(value) {
                return None;
            }
            headers.push((name.to_string(), value.trim().to_string()));
        }
        Some(Self { first, headers })
    }

    fn drop(&mut self, names: &[&str]) {
        self.headers.retain(|(n, _)| !names.iter().any(|x| n.eq_ignore_ascii_case(x)));
    }

    fn get<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| &**v)
    }

    fn bytes(&self) -> Vec<u8> {
        let mut s = format!("{}\r\n", self.first);
        for (n, v) in &self.headers {
            s.push_str(&format!("{n}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s.into_bytes()
    }
}

/// A head, and what came after it.
async fn read_head(r: &mut (impl AsyncRead + Unpin)) -> io::Result<(Head, Vec<u8>)> {
    let mut buf = Vec::new();
    loop {
        let from = buf.len().saturating_sub(3);
        if r.read_buf(&mut buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(at) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(from + at + 4);
            let head = Head::parse(&buf).ok_or(io::ErrorKind::InvalidData)?;
            return Ok((head, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

/// `host[:port]`, with nothing else in it.
fn authority(s: &str, default: u16) -> Option<(String, u16)> {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (s, default),
    };
    let ok = !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    ok.then(|| (host.to_ascii_lowercase(), port))
}

async fn one(node: &Node, mut s: TcpStream, start: &str) -> io::Result<()> {
    let (mut head, rest) = tokio::time::timeout(PATIENCE, read_head(&mut s)).await??;
    let first = std::mem::take(&mut head.first);
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return page(&mut s, "400 Bad Request", "That's not a request.").await;
    };

    // HTTPS and WebSockets: a plain tunnel to one place.
    if method == "CONNECT" {
        return match reach(node, authority(target, 443)).await {
            Ok(stream) => {
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                // Nobody speaks before our answer.
                if rest.is_empty() {
                    join(s, stream).await;
                }
                Ok(())
            }
            Err((code, why)) => page(&mut s, code, &why).await,
        };
    }

    let Some(url) = target.strip_prefix("http://") else {
        return page(&mut s, "403 Forbidden", "This is a proxy, for one browser.").await;
    };
    let (host, path) = match url.find(['/', '?']) {
        Some(i) if url.as_bytes()[i] == b'/' => (&url[..i], url[i..].to_string()),
        Some(i) => (&url[..i], format!("/{}", &url[i..])),
        None => (url, "/".to_string()),
    };
    if host == START {
        let to = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{start}/\r\nCache-Control: no-store\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        );
        s.write_all(to.as_bytes()).await?;
        return s.shutdown().await;
    }
    // Its length has to be known, so that nothing but this request can get to
    // this site: the next one on this connection might be for another.
    let mut lengths = head.get("content-length");
    let length = match (lengths.next(), lengths.next(), head.get("transfer-encoding").next()) {
        (None, None, None) => Some(0),
        (Some(n), None, None) if n.bytes().all(|b| b.is_ascii_digit()) => n.parse::<u64>().ok(),
        _ => None,
    };
    drop(lengths);
    let Some(length) = length.filter(|n| rest.len() as u64 <= *n) else {
        return page(&mut s, "411 Length Required", "How long is that?").await;
    };
    let stream = match reach(node, authority(host, 80)).await {
        Ok(stream) => stream,
        Err((code, why)) => return page(&mut s, code, &why).await,
    };

    head.first = format!("{method} {path} HTTP/1.1");
    head.drop(&[
        "host",
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "upgrade",
        "expect",
        "te",
    ]);
    head.headers.insert(0, ("Host".into(), host.to_string()));
    head.headers.push(("Connection".into(), "close".into()));
    let res = pass(&mut s, stream, head, rest, length).await;
    if res.is_err() {
        // Half a page shouldn't look like a whole one.
        let _ = s.set_zero_linger();
    }
    res
}

/// One request there, one answer back.
async fn pass(
    s: &mut TcpStream,
    stream: Stream,
    head: Head,
    rest: Vec<u8>,
    length: u64,
) -> io::Result<()> {
    let (mut from_browser, mut to_browser) = s.split();
    let (mut from_site, mut to_site) = split(stream);
    let there = async {
        let sent = async {
            to_site.write_all(&head.bytes()).await?;
            to_site.write_all(&rest).await?;
            let mut body = (&mut from_browser).take(length - rest.len() as u64);
            copy(&mut body, &mut to_site).await?;
            to_site.flush().await
        };
        if sent.await.is_err() {
            // It may have answered without hearing us out.
            return std::future::pending().await;
        }
        // The browser has no more to say on this connection. If it closes it,
        // it's lost interest; if it says something, that's not for this site.
        let _ = from_browser.read_u8().await;
    };
    let back = async {
        let (mut head, rest) = loop {
            let (head, rest) = read_head(&mut from_site).await?;
            match status(&head.first) {
                // "Go on" and the like; the real one follows.
                Some(100 | 102..=199) if rest.is_empty() => {}
                Some(200..=999) => break (head, rest),
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        };
        let words = head.first.split_once(' ').map(|(_, w)| w.to_string()).unwrap_or_default();
        head.first = format!("HTTP/1.1 {words}");
        // The browser must not use this connection for anything else: the site
        // could already have sent an "answer" to that.
        head.drop(&["connection", "proxy-connection", "keep-alive", "upgrade", "alt-svc"]);
        head.headers.push(("Connection".into(), "close".into()));
        to_browser.write_all(&head.bytes()).await?;
        to_browser.write_all(&rest).await?;
        copy(&mut from_site, &mut to_browser).await?;
        to_browser.shutdown().await
    };
    tokio::select! {
        res = back => res,
        () = there => Err(io::ErrorKind::ConnectionAborted.into()),
    }
}

fn status(first: &str) -> Option<u16> {
    let rest = first.strip_prefix("HTTP/1.1 ").or_else(|| first.strip_prefix("HTTP/1.0 "))?;
    let code = rest.split(' ').next()?;
    (code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit())).then(|| code.parse().ok())?
}

type No = (&'static str, String);

async fn reach(node: &Node, to: Option<(String, u16)>) -> Result<Stream, No> {
    let known = to.and_then(|(host, port)| {
        let (net, who) = node.resolve(&member_host(&host)?).ok()?;
        Some((net, who, port))
    });
    let Some((net, who, port)) = known else {
        let why = "This browser only reaches websites in your cxn networks.";
        return Err(("403 Forbidden", why.into()));
    };
    net.connect_key(&who, port).await.map_err(|e| {
        let why = match e {
            Gone::Refused => format!("Nothing is shared with you at port {port}."),
            Gone::NoProgram => "It's shared, but the program isn't running there.".into(),
            e => format!("No connection: {e}."),
        };
        ("502 Bad Gateway", why)
    })
}

/// Something of our own to show. `why` has nothing in it that others chose.
async fn page(s: &mut (impl AsyncWrite + Unpin), code: &str, why: &str) -> io::Result<()> {
    let why = why.replace('&', "&amp;").replace('<', "&lt;");
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>cxn</title>\
         <body style=\"font:16px monospace;margin:4em\">{why}"
    );
    let head = format!(
        "HTTP/1.1 {code}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).await?;
    s.write_all(body.as_bytes()).await?;
    s.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_names() {
        assert_eq!(site("bob.lounge", 80), "bob--lounge.localhost:80");
        assert_eq!(member_host("bob--lounge.localhost").as_deref(), Some("bob.lounge"));
        assert_eq!(member_host("a--b--lounge.localhost").as_deref(), Some("a--b.lounge"));
        let key = format!("{}.cxn", "a".repeat(52));
        let name = site(&key, 80);
        assert_eq!(member_host(name.split(':').next().unwrap()), Some(key));
        for no in ["localhost", "x.bob--lounge.localhost", "bob--lounge.localhost.evil.com"] {
            assert_eq!(member_host(no), None, "{no}");
        }
    }

    #[test]
    fn heads_are_read_one_way_only() {
        let h = Head::parse(b"GET / HTTP/1.1\r\nHost: x\r\nA:b\r\n\r\n").unwrap();
        assert_eq!(h.bytes(), b"GET / HTTP/1.1\r\nHost: x\r\nA: b\r\n\r\n");
        for bad in [
            &b"HTTP/1.1 200 OK\r\nA: b\nConnection: keep-alive\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nA: b\rConnection: keep-alive\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nA: b\r\n Connection: keep-alive\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nConnection : keep-alive\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 200\0 OK\r\n\r\n",
        ] {
            assert_eq!(Head::parse(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(status("HTTP/1.1 200 OK"), Some(200));
        assert_eq!(status("HTTP/1.0 404"), Some(404));
        for bad in ["HTTP/2 200 OK", "HTTP/1.1 20", "HTTP/1.1  200", "ICY 200 OK", ""] {
            assert_eq!(status(bad), None, "{bad}");
        }
    }

    #[test]
    fn authorities() {
        assert_eq!(authority("A--b.localhost:81", 80), Some(("a--b.localhost".into(), 81)));
        assert_eq!(authority("x", 80), Some(("x".into(), 80)));
        for bad in ["", ":80", "a@b", "a:b", "a:99999", "[::1]:80", "a/b"] {
            assert_eq!(authority(bad, 80), None, "{bad}");
        }
    }
}
