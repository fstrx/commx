//! Tor transport: a private tor process owned by this node, one ephemeral onion
//! service per room, and outbound connections through SOCKS5 with per-connection
//! circuit isolation.
//!
//! The tor process exits when the node does (`__OwningControllerProcess`), and
//! onion keys are discarded at creation (`Flags=DiscardPK`), so a room's
//! address can never come back after it's nuked.

use anyhow::{anyhow, bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

/// Virtual port every room onion listens on.
pub const ONION_PORT: u16 = 4700;

/// Longest wait for tor to answer one control command.
const CMD_TIMEOUT: Duration = Duration::from_secs(20);
/// Bytes in the file that lets us control it.
const COOKIE: usize = 32;
/// Starting over takes a while itself.
const START_OVER_AGAIN: Duration = Duration::from_secs(45);

/// When tor should start over: we had to leave the address we had, or nobody
/// says anything any more.
#[derive(Default)]
pub(super) struct Watch {
    at: Option<IpAddr>,
    left: bool,
    last: Option<Instant>,
}

impl Watch {
    /// `way_out`: the address we'd use now. `ours`: do we still have this one?
    pub fn is_time(
        &mut self,
        now: Instant,
        way_out: Option<IpAddr>,
        ours: impl Fn(IpAddr) -> bool,
        silent: bool,
    ) -> bool {
        self.left |= self.at.is_some_and(|a| !ours(a));
        if self.left || self.at.is_none() {
            self.at = way_out.or(self.at);
        }
        let again = self.last.is_none_or(|t| now.duration_since(t) >= START_OVER_AGAIN);
        // Without a network it would be for nothing.
        let time = way_out.is_some() && (self.left || silent && again);
        if time {
            self.left = false;
            self.last = Some(now);
        }
        time
    }
}

/// How to run tor.
#[derive(Clone, Debug, Default)]
pub struct TorOpts {
    pub bin: String,
    /// Bridge lines, for networks that block Tor.
    pub bridges: Vec<String>,
    /// `ClientTransportPlugin` lines, e.g. `obfs4 exec /usr/bin/obfs4proxy`.
    pub transports: Vec<String>,
}

struct Ctl {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
    /// A command timed out: a late answer would be taken for the next one's.
    broken: bool,
}

pub struct Tor {
    ctl: Mutex<Ctl>,
    /// It's another one after [`Tor::start_over`].
    socks: std::sync::Mutex<SocketAddr>,
    _child: Child,
}

impl Ctl {
    /// Send one control-port command; return the reply lines (codes stripped).
    async fn cmd(&mut self, line: &str) -> Result<Vec<String>> {
        if self.broken {
            bail!("tor stopped answering");
        }
        // Also covers the caller being dropped halfway.
        self.broken = true;
        let (lines, status) = tokio::time::timeout(CMD_TIMEOUT, self.exchange(line))
            .await
            .context("tor doesn't answer")??;
        self.broken = false;
        status.map(|()| lines)
    }

    /// Reply lines, and whether tor accepted the command.
    async fn socks(&mut self) -> Result<SocketAddr> {
        parse_socks_listener(&self.cmd("GETINFO net/listeners/socks").await?)
            .ok_or_else(|| anyhow!("tor has no SOCKS listener"))
    }

    async fn exchange(&mut self, line: &str) -> Result<(Vec<String>, Result<()>)> {
        if line.contains(['\r', '\n']) {
            bail!("bad tor command");
        }
        self.w.write_all(format!("{line}\r\n").as_bytes()).await?;
        let mut out = Vec::new();
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l).await? == 0 {
                bail!("tor control connection closed");
            }
            let l = l.trim_end_matches(['\r', '\n']);
            if l.len() < 4 {
                bail!("bad tor control reply: {l}");
            }
            let (code, sep, rest) = (&l[..3], l.as_bytes()[3], &l[4..]);
            match sep {
                b'-' => out.push(rest.to_string()),
                b'+' => {
                    out.push(rest.to_string());
                    loop {
                        let mut d = String::new();
                        if self.r.read_line(&mut d).await? == 0 {
                            bail!("tor control connection closed");
                        }
                        let d = d.trim_end_matches(['\r', '\n']);
                        if d == "." {
                            break;
                        }
                        out.push(d.to_string());
                    }
                }
                b' ' if code.starts_with('2') => {
                    out.push(rest.to_string());
                    return Ok((out, Ok(())));
                }
                b' ' => return Ok((out, Err(anyhow!("tor: {l}")))),
                _ => bail!("tor: {l}"),
            }
        }
    }
}

/// `PORT=127.0.0.1:9151` → address.
fn parse_port_file(s: &str) -> Option<SocketAddr> {
    s.lines().find_map(|l| l.trim().strip_prefix("PORT=")?.parse().ok())
}

/// `net/listeners/socks="127.0.0.1:9050" ...` → first address.
fn parse_socks_listener(lines: &[String]) -> Option<SocketAddr> {
    let l = lines.iter().find(|l| l.starts_with("net/listeners/socks="))?;
    l.split('"').nth(1)?.parse().ok()
}

/// `status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=45 ...` → 45.
fn parse_progress(lines: &[String]) -> Option<u8> {
    let l = lines.iter().find(|l| l.contains("PROGRESS="))?;
    let rest = &l[l.find("PROGRESS=")? + 9..];
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

impl Tor {
    /// Start a private tor instance with its state in `dir`.
    pub async fn launch(opts: &TorOpts, dir: &Path) -> Result<Self> {
        let bin = &opts.bin;
        let port_file = dir.join("control.port");
        let cookie_file = dir.join("control_auth_cookie");
        let _ = std::fs::remove_file(&port_file);
        let mut cmd = Command::new(bin);
        if !opts.bridges.is_empty() {
            cmd.args(["--UseBridges", "1"]);
        }
        for b in &opts.bridges {
            cmd.args(["--Bridge", b]);
        }
        for t in &opts.transports {
            cmd.args(["--ClientTransportPlugin", t]);
        }
        let child = cmd
            .arg("--ignore-missing-torrc")
            .arg("-f")
            .arg(dir.join("torrc-none"))
            .arg("--defaults-torrc")
            .arg(dir.join("torrc-defaults-none"))
            .arg("--DataDirectory")
            .arg(dir)
            .args(["--SocksPort", "127.0.0.1:auto", "--ControlPort", "127.0.0.1:auto"])
            .arg("--ControlPortWriteToFile")
            .arg(&port_file)
            .args(["--CookieAuthentication", "1"])
            .arg("--CookieAuthFile")
            .arg(&cookie_file)
            .args(["--__OwningControllerProcess", &std::process::id().to_string()])
            .args(["--AvoidDiskWrites", "1", "--Log", "err stderr"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("can't start tor ('{bin}'); install it or pass --tor-bin"))?;

        let mut ctl_addr = None;
        for _ in 0..600 {
            if let Some(a) =
                std::fs::read_to_string(&port_file).ok().and_then(|s| parse_port_file(&s))
            {
                ctl_addr = Some(a);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let ctl_addr = ctl_addr.ok_or_else(|| anyhow!("tor didn't open its control port"))?;
        let (r, w) = TcpStream::connect(ctl_addr).await?.into_split();
        let mut ctl = Ctl { r: BufReader::new(r), w, broken: false };

        // It may write this one a little later.
        let mut cookie = std::fs::read(&cookie_file);
        for _ in 0..50 {
            if cookie.as_ref().is_ok_and(|c| c.len() == COOKIE) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            cookie = std::fs::read(&cookie_file);
        }
        let cookie = cookie.context("read tor auth cookie")?;
        ctl.cmd(&format!("AUTHENTICATE {}", hex::encode(cookie))).await?;
        ctl.cmd("TAKEOWNERSHIP").await?;
        ctl.cmd("RESETCONF __OwningControllerProcess").await?;
        let socks = std::sync::Mutex::new(ctl.socks().await?);
        Ok(Self { ctl: Mutex::new(ctl), socks, _child: child })
    }

    /// Have it drop every connection it has and make new ones. After a change
    /// of network it can take minutes to see by itself that they're dead. The
    /// onion services stay.
    pub async fn start_over(&self) -> Result<()> {
        let mut ctl = self.ctl.lock().await;
        ctl.cmd("SETCONF DisableNetwork=1").await?;
        ctl.cmd("SETCONF DisableNetwork=0").await?;
        let socks = ctl.socks().await?;
        *self.socks.lock().unwrap_or_else(|e| e.into_inner()) = socks;
        Ok(())
    }

    pub async fn bootstrap_progress(&self) -> Result<u8> {
        let lines = self.ctl.lock().await.cmd("GETINFO status/bootstrap-phase").await?;
        parse_progress(&lines).ok_or_else(|| anyhow!("can't read tor bootstrap status"))
    }

    /// New onion service forwarding to `127.0.0.1:local_port`. Returns the
    /// service id (address without `.onion`). The private key never leaves tor.
    /// With `client`, only holders of the matching private key can connect.
    pub async fn add_onion(&self, local_port: u16, client: Option<&[u8; 32]>) -> Result<String> {
        let mut ctl = self.ctl.lock().await;
        // Proof-of-work makes flooding the service cost something. Tor older
        // than 0.4.9 doesn't know the option, and some builds lack it.
        let lines = match ctl.cmd(&add_onion_cmd(local_port, client, true)).await {
            Ok(l) => l,
            Err(_) => ctl.cmd(&add_onion_cmd(local_port, client, false)).await?,
        };
        lines
            .iter()
            .find_map(|l| l.strip_prefix("ServiceID="))
            .map(str::to_string)
            .ok_or_else(|| anyhow!("tor didn't return a service id"))
    }

    /// Use this key when connecting to `host` (RAM only, gone with tor).
    pub async fn add_client_key(&self, host: &str, key: &[u8; 32]) -> Result<()> {
        let id = host.strip_suffix(".onion").unwrap_or(host);
        if id.len() != 56 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            bail!("bad onion address");
        }
        let key = zeroize::Zeroizing::new(data_encoding::BASE64.encode(key));
        let line = zeroize::Zeroizing::new(format!("ONION_CLIENT_AUTH_ADD {id} x25519:{}", *key));
        self.ctl.lock().await.cmd(&line).await?;
        Ok(())
    }

    pub async fn del_onion(&self, service_id: &str) -> Result<()> {
        self.ctl.lock().await.cmd(&format!("DEL_ONION {service_id}")).await?;
        Ok(())
    }

    /// Connect to `host:port` through tor. Fresh random SOCKS credentials put
    /// every connection on its own circuit (IsolateSOCKSAuth).
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream> {
        let socks = *self.socks.lock().unwrap_or_else(|e| e.into_inner());
        let mut iso = [0u8; 16];
        OsRng.fill_bytes(&mut iso);
        socks5_connect(socks, host, port, &hex::encode(iso)).await
    }
}

fn add_onion_cmd(local_port: u16, client: Option<&[u8; 32]>, pow: bool) -> String {
    let mut s = format!(
        "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK{} ",
        if client.is_some() { ",V3Auth" } else { "" }
    );
    if pow {
        s.push_str("PoWDefensesEnabled=1 ");
    }
    s.push_str(&format!("Port={ONION_PORT},127.0.0.1:{local_port}"));
    if let Some(pk) = client {
        s.push_str(&format!(" ClientAuthV3={}", data_encoding::BASE32_NOPAD.encode(pk)));
    }
    s
}

fn connect_request(host: &str, port: u16) -> Result<Vec<u8>> {
    if host.is_empty() || host.len() > 255 {
        bail!("bad host");
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

fn socks_error(code: u8) -> &'static str {
    match code {
        1 => "general failure",
        2 => "not allowed",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        0xF0 => "onion descriptor not found (not published yet, or gone)",
        0xF1 => "onion descriptor invalid",
        0xF2 => "onion introduction failed",
        0xF3 => "onion rendezvous failed",
        0xF6 => "bad onion address",
        _ => "unknown error",
    }
}

async fn socks5_connect(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    isolation: &str,
) -> Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await.context("tor SOCKS port unreachable")?;
    s.set_nodelay(true)?;
    // Offer only username/password auth: tor uses the creds purely for isolation.
    s.write_all(&[5, 1, 2]).await?;
    let mut two = [0u8; 2];
    s.read_exact(&mut two).await?;
    if two != [5, 2] {
        bail!("SOCKS proxy refused auth method");
    }
    let mut auth = vec![1, isolation.len() as u8];
    auth.extend_from_slice(isolation.as_bytes());
    auth.extend_from_slice(&[1, b'x']);
    s.write_all(&auth).await?;
    s.read_exact(&mut two).await?;
    if two != [1, 0] {
        bail!("SOCKS auth failed");
    }
    s.write_all(&connect_request(host, port)?).await?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[1] != 0 {
        bail!("tor: {}", socks_error(head[1]));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).await?;
            n[0] as usize
        }
        _ => bail!("bad SOCKS reply"),
    } + 2;
    let mut sink = vec![0u8; skip];
    s.read_exact(&mut sink).await?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_control_replies() {
        assert_eq!(
            parse_port_file("PORT=127.0.0.1:41234\n"),
            Some("127.0.0.1:41234".parse().unwrap())
        );
        let socks = vec![r#"net/listeners/socks="127.0.0.1:39001" "127.0.0.1:39002""#.to_string()];
        assert_eq!(parse_socks_listener(&socks), Some("127.0.0.1:39001".parse().unwrap()));
        let boot =
            vec!["status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=45 TAG=loading_status"
                .to_string()];
        assert_eq!(parse_progress(&boot), Some(45));
    }

    #[test]
    fn it_starts_over_when_the_way_out_changed_or_all_is_silent() {
        let (home, cafe) = (IpAddr::from([192, 168, 1, 2]), IpAddr::from([10, 0, 0, 2]));
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut w = Watch::default();
        assert!(!w.is_time(at(0), Some(home), |_| true, false));
        // One more way out, but the old address is still good: no need.
        assert!(!w.is_time(at(1), Some(cafe), |_| true, false));
        // Gone; and only with a new one is there a point.
        assert!(!w.is_time(at(2), None, |_| false, true));
        assert!(!w.is_time(at(3), None, |_| true, true));
        assert!(w.is_time(at(4), Some(cafe), |_| true, true));
        assert!(!w.is_time(at(5), Some(cafe), |_| true, false));
        // Silence alone, but not all the time. Another change counts at once.
        assert!(!w.is_time(at(40), Some(cafe), |_| true, true));
        assert!(w.is_time(at(50), Some(cafe), |_| true, true));
        assert!(!w.is_time(at(51), Some(cafe), |_| true, true));
        assert!(w.is_time(at(52), Some(home), |a| a == home, false));
        assert!(!w.is_time(at(53), Some(home), |a| a == home, false));
    }

    #[test]
    fn onion_commands() {
        assert_eq!(
            add_onion_cmd(5000, None, false),
            "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK Port=4700,127.0.0.1:5000"
        );
        let c = add_onion_cmd(5000, Some(&[7; 32]), true);
        assert!(c.contains("Flags=DiscardPK,V3Auth PoWDefensesEnabled=1 Port="), "{c}");
        assert_eq!(c.split("ClientAuthV3=").nth(1).unwrap().len(), 52);
    }

    /// A real tor accepts our commands. `DisableNetwork`: nothing leaves this
    /// machine. Skipped where tor isn't installed.
    #[tokio::test]
    async fn an_offline_tor_understands_us() {
        let dir = std::env::temp_dir().join(format!("cx-tor-cmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cookie = dir.join("control_auth_cookie");
        let port_file = dir.join("control.port");
        let child = Command::new("tor")
            .args(["--ignore-missing-torrc", "-f"])
            .arg(dir.join("none"))
            .arg("--DataDirectory")
            .arg(&dir)
            .args(["--DisableNetwork", "1", "--SocksPort", "0"])
            .args(["--ControlPort", "127.0.0.1:auto", "--ControlPortWriteToFile"])
            .arg(&port_file)
            .args(["--CookieAuthentication", "1", "--CookieAuthFile"])
            .arg(&cookie)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn();
        let Ok(child) = child else {
            eprintln!("no tor here; skipped");
            return;
        };
        let mut addr = None;
        for _ in 0..100 {
            addr = std::fs::read_to_string(&port_file).ok().and_then(|s| parse_port_file(&s));
            if addr.is_some() && cookie.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (r, w) = TcpStream::connect(addr.expect("control port")).await.unwrap().into_split();
        let mut ctl = Ctl { r: BufReader::new(r), w, broken: false };
        let auth = hex::encode(std::fs::read(&cookie).unwrap());
        ctl.cmd(&format!("AUTHENTICATE {auth}")).await.unwrap();
        let t = Tor {
            ctl: Mutex::new(ctl),
            socks: std::sync::Mutex::new("127.0.0.1:1".parse().unwrap()),
            _child: child,
        };
        let secret = x25519_dalek::StaticSecret::from([9; 32]);
        let public = *x25519_dalek::PublicKey::from(&secret).as_bytes();
        let id = t.add_onion(1, Some(&public)).await.unwrap();
        t.add_client_key(&format!("{id}.onion"), secret.as_bytes()).await.unwrap();
        let open = t.add_onion(1, None).await.unwrap();
        assert_ne!(id, open);
        assert!(t.ctl.lock().await.cmd("NONSENSE").await.is_err());
        t.del_onion(&id).await.expect("an error reply doesn't break the connection");
        assert!(t.del_onion(&id).await.is_err());
        drop(t);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_socks_request() {
        let r = connect_request("abc.onion", 4700).unwrap();
        assert_eq!(&r[..5], &[5, 1, 0, 3, 9]);
        assert_eq!(&r[5..14], b"abc.onion");
        assert_eq!(&r[14..], &4700u16.to_be_bytes());
        assert!(connect_request("", 1).is_err());
    }
}
