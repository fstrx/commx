//! A SOCKS5 proxy (RFC 1928) that leads into networks, and nowhere else.

use rand::{rngs::OsRng, RngCore};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{bind, is_ours, join, serve, Running};
use crate::api::Node;
use crate::tunnel::Gone;

const NO_AUTH: u8 = 0;
const PASSWORD: u8 = 2;
const NOTHING_SUITS: u8 = 0xff;

const OK: u8 = 0;
const NOT_ALLOWED: u8 = 2;
const UNREACHABLE: u8 = 4;
const REFUSED: u8 = 5;
const TIMED_OUT: u8 = 6;
const NO_SUCH_COMMAND: u8 = 7;
const NO_SUCH_ADDRESS: u8 = 8;

/// For a program to say what it wants.
const PATIENCE: Duration = Duration::from_secs(10);

/// A running proxy. It stops when this is dropped.
pub struct Socks {
    addr: SocketAddr,
    password: String,
    _task: Running,
}

impl Socks {
    pub(crate) async fn start(node: Node, port: u16, anyone: bool) -> io::Result<Self> {
        let l = bind(port).await?;
        let addr = l.local_addr()?;
        let mut secret = [0u8; 16];
        OsRng.fill_bytes(&mut secret);
        let password = hex::encode(secret);
        let pw = password.clone();
        let task = tokio::spawn(serve(l, move |s| {
            let (node, pw) = (node.clone(), pw.clone());
            async move {
                let _ = one(node, s, anyone, &pw).await;
            }
        }));
        Ok(Self { addr, password, _task: Running(task.abort_handle()) })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// For programs whose owner can't be told, or isn't you: with this
    /// password they're let in anyway. New for each run.
    pub fn url(&self) -> String {
        format!("socks5h://cxn:{}@{}", self.password, self.addr)
    }
}

async fn one(node: Node, mut s: TcpStream, anyone: bool, password: &str) -> io::Result<()> {
    let ours = anyone || is_ours(&s).await;
    let asked = tokio::time::timeout(PATIENCE, hello(&mut s, ours, password)).await??;
    let Some((host, port)) = asked else { return Ok(()) };
    // Only our names: this isn't a way out, and a program pointed here by
    // mistake should notice.
    let Ok((net, who)) = node.resolve_strict(&host) else {
        return reply(&mut s, NOT_ALLOWED).await;
    };
    match net.connect_key(&who, port).await {
        Ok(stream) => {
            reply(&mut s, OK).await?;
            join(s, stream).await;
            Ok(())
        }
        Err(why) => {
            let code = match why {
                Gone::Refused | Gone::NoProgram | Gone::TooMany => REFUSED,
                Gone::TimedOut => TIMED_OUT,
                _ => UNREACHABLE,
            };
            reply(&mut s, code).await
        }
    }
}

async fn reply(s: &mut (impl AsyncWrite + Unpin), code: u8) -> io::Result<()> {
    // Where we connected from means nothing here: all zeros.
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Up to the request. `None`: refused, and told so.
async fn hello<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    ours: bool,
    password: &str,
) -> io::Result<Option<(String, u16)>> {
    if s.read_u8().await? != 5 {
        return Ok(None);
    }
    let methods = short(s).await?;
    let method = if ours && methods.contains(&NO_AUTH) {
        NO_AUTH
    } else if methods.contains(&PASSWORD) {
        PASSWORD
    } else {
        NOTHING_SUITS
    };
    s.write_all(&[5, method]).await?;
    match method {
        NO_AUTH => {}
        PASSWORD => {
            if s.read_u8().await? != 1 {
                return Ok(None);
            }
            let _user = short(s).await?;
            let given = short(s).await?;
            // Hashes, so the time it takes says nothing about how much fits.
            let right = blake3::hash(&given) == blake3::hash(password.as_bytes());
            let ok = ours || right;
            s.write_all(&[1, u8::from(!ok)]).await?;
            if !ok {
                return Ok(None);
            }
        }
        _ => return Ok(None),
    }

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    let [5, command, _, kind] = head else { return Ok(None) };
    let host = match kind {
        3 => String::from_utf8(short(s).await?).ok(),
        1 | 4 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip[..if kind == 1 { 4 } else { 16 }]).await?;
            None
        }
        _ => return Ok(None),
    };
    let port = s.read_u16().await?;
    if command != 1 {
        reply(s, NO_SUCH_COMMAND).await?;
        return Ok(None);
    }
    match host {
        Some(host) => Ok(Some((host, port))),
        // They looked the name up themselves (or tried to).
        None => {
            reply(s, NO_SUCH_ADDRESS).await?;
            Ok(None)
        }
    }
}

/// A length in one byte, then that much.
async fn short(s: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; s.read_u8().await? as usize];
    s.read_exact(&mut v).await?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the proxy makes of these bytes, and what it answers.
    async fn talk(ours: bool, said: &[u8]) -> (Option<(String, u16)>, Vec<u8>) {
        let (mut us, mut them) = tokio::io::duplex(1024);
        them.write_all(said).await.unwrap();
        them.shutdown().await.unwrap();
        let asked = hello(&mut us, ours, "secret").await.ok().flatten();
        drop(us);
        let mut answer = Vec::new();
        them.read_to_end(&mut answer).await.unwrap();
        (asked, answer)
    }

    fn login(password: &[u8]) -> Vec<u8> {
        let mut m = vec![5, 2, NO_AUTH, PASSWORD, 1, 3];
        m.extend(b"cxn");
        m.push(password.len() as u8);
        m.extend(password);
        m.extend([5, 1, 0, 3, 5]);
        m.extend(b"b.cxn\0\x50");
        m
    }

    #[tokio::test]
    async fn strangers_need_the_password() {
        let wants = Some(("b.cxn".to_string(), 80));
        assert_eq!(talk(false, &login(b"secret")).await, (wants.clone(), vec![5, 2, 1, 0]));
        for wrong in [&b"Secret"[..], b"secre", b"secrets", b""] {
            assert_eq!(talk(false, &login(wrong)).await, (None, vec![5, 2, 1, 1]));
        }
        let mut no_login = vec![5, 1, NO_AUTH, 5, 1, 0, 3, 5];
        no_login.extend(b"b.cxn\0\x50");
        assert_eq!(talk(false, &no_login).await, (None, vec![5, NOTHING_SUITS]));
        assert_eq!(talk(true, &no_login).await, (wants, vec![5, NO_AUTH]));
    }

    #[tokio::test]
    async fn only_connect_only_names() {
        let ask = |command, rest: &[u8]| [&[5, 1, 0, 5, command, 0][..], rest].concat();
        let name = b"\x03\x05b.cxn\0\x50";
        for command in [2, 3] {
            let (asked, answer) = talk(true, &ask(command, name)).await;
            assert_eq!((asked, answer[3]), (None, NO_SUCH_COMMAND));
        }
        let (asked, answer) = talk(true, &ask(1, &[1, 127, 0, 0, 1, 0, 80])).await;
        assert_eq!((asked, answer[3]), (None, NO_SUCH_ADDRESS));
        let mut six = vec![4; 1];
        six.extend([0; 18]);
        assert_eq!(talk(true, &ask(1, &six)).await.1[3], NO_SUCH_ADDRESS);
        // Cut short anywhere, or HTTP: no answer that lets anyone in.
        let whole = ask(1, name);
        for n in 0..whole.len() {
            assert_eq!(talk(true, &whole[..n]).await.0, None, "{n}");
        }
        assert_eq!(talk(true, b"GET / HTTP/1.1\r\n\r\n").await, (None, vec![]));
    }
}
