//! The part of UPnP that opens ports: shout for a router, read what it can do
//! (XML over HTTP), and tell it (SOAP).
//!
//! Anyone in the home network can answer the shout, so only the router itself
//! is listened to, and nothing makes us connect anywhere else.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use super::{Closed, Mapping, Proto};

const SEARCH: [&str; 3] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
];
/// It may take up to two seconds to answer, as we tell it.
const SEARCH_TIME: Duration = Duration::from_millis(2500);
/// It may answer more than once, or have a second face.
const MORE_TIME: Duration = Duration::from_millis(400);
const HTTP_TIME: Duration = Duration::from_secs(5);
/// No router has more to say than this.
const MAX_HTTP: usize = 512 * 1024;
/// What the router's list of open ports calls it.
const NAME: &str = "cxn";

pub struct Client {
    /// Us, as the router sees us.
    me: Ipv4Addr,
    wan: Service,
    /// For routers that let nothing in over IPv6 unless asked.
    firewall: Option<Service>,
}

#[derive(Clone, Debug, PartialEq)]
struct Service {
    at: SocketAddrV4,
    path: String,
    kind: String,
}

/// Why a call didn't work.
#[derive(Debug, PartialEq)]
enum Fault {
    /// It said so, with this number.
    Code(u16),
    Silent,
}

impl From<Fault> for Closed {
    fn from(f: Fault) -> Self {
        match f {
            Fault::Silent => Closed::Unwilling,
            Fault::Code(606) => Closed::Refused("it isn't allowed to".into()),
            Fault::Code(728) => Closed::Refused("it has no ports left".into()),
            Fault::Code(n) => Closed::Refused(format!("UPnP error {n}")),
        }
    }
}

/// Where a search leads: only the router's own word about itself counts.
fn location(answer: &[u8], router: Ipv4Addr) -> Option<(SocketAddrV4, String)> {
    let text = std::str::from_utf8(answer).ok()?;
    let line = text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
    })?;
    url(line, router)
}

/// The parts of an `http://` address at this router, or nothing.
fn url(s: &str, router: Ipv4Addr) -> Option<(SocketAddrV4, String)> {
    let rest = s.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &s[7..])?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (ip, port) = host.split_once(':').unwrap_or((host, "80"));
    let at = SocketAddrV4::new(ip.parse().ok()?, port.parse().ok()?);
    let path = if path.is_empty() { "/" } else { path };
    (*at.ip() == router && at.port() != 0 && fits_a_line(path)).then(|| (at, path.into()))
}

/// Nothing that could end the line of a request.
fn fits_a_line(s: &str) -> bool {
    !s.is_empty() && s.len() < 1000 && s.bytes().all(|b| b.is_ascii_graphic())
}

async fn search(ssdp: SocketAddrV4, router: Ipv4Addr, me: Ipv4Addr) -> Vec<(SocketAddrV4, String)> {
    let mut found = Vec::new();
    // From the address the router knows, so it goes out where the router is.
    let Ok(sock) = UdpSocket::bind((me, 0)).await else { return found };
    let shout = async {
        for pause in [300, 700] {
            for st in SEARCH {
                let m = format!(
                    "M-SEARCH * HTTP/1.1\r\nHOST: {ssdp}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n"
                );
                let _ = sock.send_to(m.as_bytes(), ssdp).await;
                // Some only listen to this.
                let _ = sock.send_to(m.as_bytes(), (router, ssdp.port())).await;
            }
            tokio::time::sleep(Duration::from_millis(pause)).await;
        }
        std::future::pending::<()>().await
    };
    let hear = async {
        let mut buf = [0u8; 2048];
        let mut end = tokio::time::Instant::now() + SEARCH_TIME;
        while let Ok(res) = tokio::time::timeout_at(end, sock.recv_from(&mut buf)).await {
            // Windows: nobody was at one of the ports we sent to.
            let Ok((n, from)) = res else { continue };
            if from.ip() != IpAddr::V4(router) {
                continue;
            }
            if let Some(l) = location(&buf[..n], router).filter(|l| !found.contains(l)) {
                found.push(l);
                end = end.min(tokio::time::Instant::now() + MORE_TIME);
            }
        }
    };
    tokio::select! {
        () = shout => {}
        () = hear => {}
    }
    found
}

/// One request, and the status and body of the answer.
async fn http(at: SocketAddrV4, request: String) -> Option<(u16, String)> {
    let whole = async {
        let mut s = TcpStream::connect(at).await.ok()?;
        s.write_all(request.as_bytes()).await.ok()?;
        let mut all = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
            }
            if all.len() > MAX_HTTP {
                return None;
            }
            // Some keep it open, though we ask them not to.
            if complete(&all) {
                break;
            }
        }
        answer(&all)
    };
    tokio::time::timeout(HTTP_TIME, whole).await.ok()?
}

/// Head and body of what came so far.
fn split(all: &[u8]) -> Option<(&str, &[u8])> {
    let end = all.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((std::str::from_utf8(&all[..end]).ok()?, &all[end + 4..]))
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn is_chunked(head: &str) -> bool {
    header(head, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

fn complete(all: &[u8]) -> bool {
    let Some((head, body)) = split(all) else { return false };
    if is_chunked(head) {
        return unchunk(body).1;
    }
    let len = header(head, "content-length").and_then(|v| v.parse::<usize>().ok());
    len.is_some_and(|n| body.len() >= n)
}

/// What's there of a body in chunks, and whether that's all of it.
fn unchunk(mut b: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(end) = b.windows(2).position(|w| w == b"\r\n") else { return (out, false) };
        let size = std::str::from_utf8(&b[..end]).ok().and_then(|l| l.split(';').next());
        let size = size.and_then(|s| usize::from_str_radix(s.trim(), 16).ok());
        match size {
            Some(0) => return (out, true),
            // As much as we take at all; also keeps the sums below small.
            Some(n) if n <= MAX_HTTP => {
                let have = &b[end + 2..];
                out.extend_from_slice(&have[..n.min(have.len())]);
                match have.get(n + 2..) {
                    Some(rest) => b = rest,
                    None => return (out, false),
                }
            }
            _ => return (out, false),
        }
    }
}

fn answer(all: &[u8]) -> Option<(u16, String)> {
    let (head, body) = split(all)?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    let body = if is_chunked(head) { unchunk(body).0 } else { body.to_vec() };
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

/// What's between `<name>` and the next closing tag, whatever the prefix.
/// Good enough for elements that hold only text, or are looked through again.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = xml;
    loop {
        let open = &rest[rest.find('<')? + 1..];
        let end = open.find('>')?;
        let tag = open[..end].split(|c: char| c.is_whitespace() || c == '/').next()?;
        let inside = &open[end + 1..];
        if tag.rsplit(':').next() == Some(name) && !tag.is_empty() && !open.starts_with('/') {
            if open[..end].ends_with('/') {
                return Some("");
            }
            let close = format!("</{tag}");
            return Some(&inside[..inside.find(&close)?]);
        }
        rest = inside;
    }
}

fn services(xml: &str, at: SocketAddrV4) -> Vec<Service> {
    let mut out = Vec::new();
    let mut rest = xml;
    // Very old ones have addresses relative to this.
    let base = element(xml, "URLBase").and_then(|b| url(b.trim(), *at.ip()));
    let at = base.map_or(at, |(at, _)| at);
    while let Some(i) = rest.find("<service>") {
        rest = &rest[i + "<service>".len()..];
        let Some(this) = rest.find("</service>").map(|end| &rest[..end]) else { break };
        let (Some(kind), Some(to)) = (element(this, "serviceType"), element(this, "controlURL"))
        else {
            continue;
        };
        let (kind, to) = (kind.trim(), to.trim().replace("&amp;", "&"));
        let absolute = to.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"));
        let place = if absolute {
            url(&to, *at.ip())
        } else {
            let path = if to.starts_with('/') { to } else { format!("/{to}") };
            fits_a_line(&path).then_some((at, path))
        };
        let name = kind.strip_prefix("urn:schemas-upnp-org:service:");
        let plain = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':');
        if let (Some((at, path)), Some(true)) = (place, name.map(plain)) {
            out.push(Service { at, path, kind: kind.into() });
        }
    }
    out
}

impl Service {
    fn is(&self, name: &str) -> bool {
        self.kind.split(':').nth(3) == Some(name)
    }

    async fn call(&self, action: &str, args: &[(&str, String)]) -> Result<String, Fault> {
        // Nothing in the arguments is anyone else's, so nothing needs escaping.
        let args: String = args.iter().map(|(k, v)| format!("<{k}>{v}</{k}>")).collect();
        let kind = &self.kind;
        let body = format!(
            "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:{action} xmlns:u=\"{kind}\">{args}</u:{action}></s:Body></s:Envelope>\r\n"
        );
        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n\
             SOAPAction: \"{kind}#{action}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.path,
            self.at,
            body.len()
        );
        match http(self.at, request).await {
            Some((200, body)) => Ok(body),
            Some((_, body)) => Err(element(&body, "errorCode")
                .and_then(|c| c.trim().parse().ok())
                .map_or(Fault::Silent, Fault::Code)),
            None => Err(Fault::Silent),
        }
    }

    async fn outside(&self) -> Result<Ipv4Addr, Fault> {
        let body = self.call("GetExternalIPAddress", &[]).await?;
        let ip = element(&body, "NewExternalIPAddress").and_then(|ip| ip.trim().parse().ok());
        ip.filter(|ip: &Ipv4Addr| !ip.is_unspecified()).ok_or(Fault::Silent)
    }
}

fn name(p: Proto) -> String {
    if p == Proto::Udp { "UDP" } else { "TCP" }.into()
}

impl Client {
    pub async fn find(ssdp: SocketAddrV4, router: Ipv4Addr) -> Option<Self> {
        let me = super::me(SocketAddrV4::new(router, ssdp.port()))?;
        let mut firewall = None;
        let mut second = None;
        for (at, path) in search(ssdp, router, me).await {
            let ask = format!("GET {path} HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n");
            let Some((200, xml)) = http(at, ask).await else { continue };
            let all = services(&xml, at);
            firewall = firewall.or(all.iter().find(|s| s.is("WANIPv6FirewallControl")).cloned());
            for wan in
                all.into_iter().filter(|s| s.is("WANIPConnection") || s.is("WANPPPConnection"))
            {
                // A router lists every way out it could have, used or not.
                match wan.outside().await {
                    Ok(ip) if super::is_public(ip.into()) => {
                        return Some(Self { me, wan, firewall });
                    }
                    Ok(_) => second = second.or(Some(wan)),
                    Err(_) => {}
                }
            }
        }
        second.map(|wan| Self { me, wan, firewall })
    }

    /// Does this port lead to somebody else already? Some routers would just
    /// take it from them.
    async fn taken(&self, p: Proto, port: u16, outside: u16) -> bool {
        let args = [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", outside.to_string()),
            ("NewProtocol", name(p)),
        ];
        let Ok(body) = self.wan.call("GetSpecificPortMappingEntry", &args).await else {
            return false;
        };
        let is = |what: &str, ours: String| element(&body, what).is_some_and(|v| v.trim() == ours);
        !(is("NewInternalClient", self.me.to_string()) && is("NewInternalPort", port.to_string()))
    }

    pub async fn open(
        &self,
        p: Proto,
        port: u16,
        want: u16,
        lease: Duration,
    ) -> Result<Mapping, Closed> {
        let ip = self.wan.outside().await?;
        if self.taken(p, port, want).await {
            return Err(Closed::Refused("the port is taken".into()));
        }
        let add = |lease: Duration| {
            let args = [
                ("NewRemoteHost", String::new()),
                ("NewExternalPort", want.to_string()),
                ("NewProtocol", name(p)),
                ("NewInternalPort", port.to_string()),
                ("NewInternalClient", self.me.to_string()),
                ("NewEnabled", "1".into()),
                ("NewPortMappingDescription", NAME.into()),
                ("NewLeaseDuration", lease.as_secs().to_string()),
            ];
            async move { self.wan.call("AddPortMapping", &args).await }
        };
        match add(lease).await {
            // Many only know ports that stay open until told otherwise.
            Err(Fault::Code(725 | 402)) => add(Duration::ZERO).await?,
            res => res?,
        };
        Ok(Mapping { outside: SocketAddrV4::new(ip, want), lease })
    }

    pub async fn close(&self, p: Proto, port: u16, outside: u16) {
        // Not somebody else's, if ours was gone and the port given away.
        if self.taken(p, port, outside).await {
            return;
        }
        let args = [
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", outside.to_string()),
            ("NewProtocol", name(p)),
        ];
        let _ = self.wan.call("DeletePortMapping", &args).await;
    }

    /// Let others in at our IPv6 address. Returns what to call it when closing.
    pub async fn pinhole(&self, p: Proto, at: (Ipv6Addr, u16), lease: Duration) -> Option<u16> {
        let args = [
            ("RemoteHost", String::new()),
            ("RemotePort", "0".into()),
            ("InternalClient", at.0.to_string()),
            ("InternalPort", at.1.to_string()),
            ("Protocol", if p == Proto::Udp { "17" } else { "6" }.into()),
            ("LeaseTime", lease.as_secs().to_string()),
        ];
        let body = self.firewall.as_ref()?.call("AddPinhole", &args).await.ok()?;
        element(&body, "UniqueID")?.trim().parse().ok()
    }

    pub async fn keep_pinhole(&self, id: u16, lease: Duration) -> bool {
        let args = [("UniqueID", id.to_string()), ("NewLeaseTime", lease.as_secs().to_string())];
        match &self.firewall {
            Some(f) => f.call("UpdatePinhole", &args).await.is_ok(),
            None => false,
        }
    }

    pub async fn close_pinhole(&self, id: u16) {
        if let Some(f) = &self.firewall {
            let _ = f.call("DeletePinhole", &[("UniqueID", id.to_string())]).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    #[test]
    fn only_the_router_itself() {
        let to = |s: &str| url(s, ROUTER).map(|(at, path)| (at.port(), path));
        assert_eq!(to("http://192.168.1.1:5000/a?b=c"), Some((5000, "/a?b=c".into())));
        assert_eq!(to("HTTP://192.168.1.1"), Some((80, "/".into())));
        for bad in [
            "http://192.168.1.2/",
            "http://127.0.0.1/",
            "http://example.com/",
            "http://192.168.1.1@evil/",
            "http://192.168.1.1:0/",
            "http://192.168.1.1:99999/",
            "https://192.168.1.1/",
            "http://192.168.1.1/a b",
            "http://192.168.1.1/a\r\nX: y",
            "http",
            "é",
            "",
        ] {
            assert_eq!(to(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_description_can_not_send_us_away() {
        let at = SocketAddrV4::new(ROUTER, 5000);
        let one = |kind: &str, to: &str| {
            let xml = format!(
                "<service><serviceType>{kind}</serviceType><controlURL>{to}</controlURL></service>"
            );
            services(&xml, at).pop().map(|s| (s.at.port(), s.path))
        };
        let wan = "urn:schemas-upnp-org:service:WANIPConnection:1";
        assert_eq!(one(wan, "/x"), Some((5000, "/x".into())));
        assert_eq!(one(wan, "http://192.168.1.1:81/y"), Some((81, "/y".into())));
        assert_eq!(one(wan, "http://192.168.1.7:81/y"), None);
        assert_eq!(one(wan, "/x y"), None);
        assert_eq!(one("urn:schemas-upnp-org:service:WANIPConnection:1\"><evil", "/x"), None);
        assert_eq!(one("urn:other:service:WANIPConnection:1", "/x"), None);
    }

    #[test]
    fn elements() {
        assert_eq!(element("<a><b x=\"1\">t</b></a>", "b"), Some("t"));
        assert_eq!(element("<n:b>t</n:b>", "b"), Some("t"));
        assert_eq!(element("<bb>no</bb><b/>", "b"), Some(""));
        for bad in ["", "<", "<b", "<b>", "</b>", "<b>x</c>", "b>", "<>", "< b>x</ b>"] {
            assert_eq!(element(bad, "b"), None, "{bad:?}");
        }
    }

    /// Nothing a router sends may take us down.
    #[test]
    fn noise_is_survived() {
        use rand::{rngs::StdRng, Rng, SeedableRng};
        let rng = &mut StdRng::seed_from_u64(1);
        let at = SocketAddrV4::new(ROUTER, 80);
        let parts = [
            "<",
            ">",
            "/",
            "<service>",
            "</service>",
            "<serviceType>",
            "</serviceType>",
            ":",
            "<controlURL>",
            "</controlURL>",
            "http://",
            "HTTP/1.1 200 OK",
            "\r\n",
            "\r\n\r\n",
            "Transfer-Encoding: chunked",
            "Content-Length: 5",
            "ffffffffffffffff",
            "5",
            "é",
            "LOCATION:",
            "<URLBase>",
            " ",
            "0",
        ];
        for _ in 0..50_000 {
            let n = rng.gen_range(0..14);
            let s: String = (0..n).map(|_| parts[rng.gen_range(0..parts.len())]).collect();
            let _ = (services(&s, at), element(&s, "URLBase"), location(s.as_bytes(), ROUTER));
            let _ = (complete(s.as_bytes()), answer(s.as_bytes()), unchunk(s.as_bytes()));
        }
    }
}
