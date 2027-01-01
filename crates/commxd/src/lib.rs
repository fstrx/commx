//! commxd as a library: the commx node.
//!
//! The desktop `commxd` binary and the Android app both run [`run`]; the only
//! difference is how the UI connects ([`Control`]): a private unix socket /
//! named pipe on desktop, an in-process pipe on Android.

mod call;
mod files;
mod ipc_server;
mod lines;
mod power;
mod radio;
mod state;
mod transfer;
mod web;

pub use files::{hand_over, take_handed};

pub use commx_core::local_ipc::{Reader, Writer};
pub use radio::RadioOpts;

use anyhow::{Context, Result};
use commx_core::local_ipc;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

use cxn::engine::transport::{tor::TorOpts, Transport};
use cxn::engine::{self, supervise};
use state::{lock, Daemon, Shared};

/// Every address, IPv4 and IPv6. (On Windows an IPv6 socket is only that.)
pub const DEFAULT_LISTEN: &str = if cfg!(windows) { "0.0.0.0:4700" } else { "[::]:4700" };

#[derive(Default)]
pub struct Config {
    /// Where encrypted alias files and blobs live.
    pub data_dir: PathBuf,
    /// Address to accept peers on.
    pub listen: String,
    /// Address put in invites, if peers reach us differently.
    pub advertise: Option<String>,
    /// Have the router let others in.
    pub open_port: bool,
    /// Hold an OS sleep inhibitor while rooms are live (desktop only; on
    /// Android the app holds a wake lock instead).
    pub keep_awake: bool,
    pub tor: bool,
    pub tor_bin: String,
    /// Tor bridge lines and `ClientTransportPlugin` lines, for networks that
    /// block Tor.
    pub tor_bridges: Vec<String>,
    pub tor_transports: Vec<String>,
    pub no_udp: bool,
    /// Serve the browser client (files in this dir) and accept browser
    /// members over WebSocket on the peer port.
    pub web_dir: Option<PathBuf>,
    /// Serve the browser client over HTTPS (self-signed, per run). Browsers
    /// only allow the microphone in a secure context.
    pub web_tls: bool,
    /// Stop when the last client has gone and there are no rooms left.
    pub while_needed: bool,
    /// A radio link that rooms can move onto with `/radio` (SPEC §18).
    pub radio: Option<RadioOpts>,
}

/// How UI clients reach the daemon.
pub enum Control {
    /// Unix socket path / Windows pipe name, restricted to the current user.
    Endpoint(String),
    /// In-process connections (Android): each item is one client's pipe.
    InProcess(mpsc::UnboundedReceiver<(Reader, Writer)>),
}

/// Nobody may be there to read it, which isn't worth a panic.
pub fn say(msg: impl std::fmt::Display) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{msg}");
}

fn log(msg: &str) {
    say(format!("commxd: {msg}"));
}

/// Report a panic by where it happened and nothing else. See `cxn::engine::supervise`.
pub fn install_panic_hook() {
    cxn::set_log(log);
    supervise::install_panic_hook();
}

/// The data folder. A new one is only for us; one that was there keeps its
/// permissions, since others may use it too. What we put in it is private
/// either way.
fn data_folder(p: &Path) -> Result<()> {
    if p.is_dir() {
        return Ok(());
    }
    private_dir(p)
}

/// Create a directory only we can read. On Windows and Android the
/// user/app-private location's inherited permissions already restrict it.
pub fn private_dir(p: &Path) -> Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Resolves once nobody needs us any more.
async fn unused(shared: &Shared) {
    /// For the first client to come, and for one that comes right back.
    const FIRST: Duration = Duration::from_secs(30);
    const AGAIN: Duration = Duration::from_secs(2);
    let mut busy = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let d = lock(shared);
        if Arc::strong_count(&d.clients) > 1 || d.rooms().next().is_some() {
            busy = std::time::Instant::now();
        }
        // One may have come and gone while we slept.
        let (limit, since) = d.came.map_or((FIRST, busy), |t| (AGAIN, busy.max(t)));
        if since.elapsed() > limit {
            return;
        }
    }
}

/// Run the node until `shutdown` resolves, then nuke every room (going down
/// is a node drop) and return.
pub async fn run(cfg: Config, control: Control, shutdown: impl Future<Output = ()>) -> Result<()> {
    cxn::set_log(log);
    let data_dir = cfg.data_dir.clone();
    data_folder(&data_dir)?;
    // First of all: a second daemon here would delete the first one's files.
    let (_data_lock, locked) = files::lock_data_dir(&data_dir)?;
    let control = match control {
        Control::Endpoint(endpoint) => {
            // Create a missing socket parent privately, but never chmod an existing
            // directory (it might be /tmp). The socket itself is 0600 and peer-UID checked.
            #[cfg(unix)]
            if let Some(parent) =
                Path::new(&endpoint).parent().filter(|p| !p.as_os_str().is_empty() && !p.exists())
            {
                private_dir(parent)?;
            }
            let l = local_ipc::Listener::bind(&endpoint)
                .with_context(|| format!("control endpoint {endpoint}"))?;
            ipc_server::ControlSource::Listener(Arc::new(tokio::sync::Mutex::new(l)))
        }
        Control::InProcess(rx) => {
            ipc_server::ControlSource::InProcess(Arc::new(tokio::sync::Mutex::new(rx)))
        }
    };
    // Without a lock, they may be another daemon's.
    if locked {
        files::purge_orphans(&data_dir);
    }

    // Try the thing every key will need, so a refusal is known from the start.
    drop(commx_core::secmem::Locked::<32>::random());
    if commx_core::secmem::memory_lock_failed() {
        say("commxd: can't lock memory (limit too low?): keys may end up in swap. \
             Raise the memlock limit (ulimit -l, LimitMEMLOCK=).");
    }

    // In Tor mode there's no common port: every room listens on its own
    // loopback port that only its onion address leads to.
    let tcp = if cfg.tor { None } else { Some(engine::bind(&cfg.listen).await?) };
    let bound: Option<SocketAddr> = tcp.as_ref().map(|t| t.local_addr()).transpose()?;
    let transport = match &tcp {
        None => {
            let net = Arc::new(Transport::tor());
            let tor_dir = data_dir.join("tor");
            private_dir(&tor_dir)?;
            let opts = TorOpts {
                bin: cfg.tor_bin.clone(),
                bridges: cfg.tor_bridges.clone(),
                transports: cfg.tor_transports.clone(),
            };
            net.start_tor(opts, tor_dir);
            net
        }
        Some(tcp) => {
            let advertise = match &cfg.advertise {
                Some(a) => a.clone(),
                None => engine::reachable_at(tcp)?,
            };
            Arc::new(Transport::tcp(advertise).listening_at(tcp.local_addr()?))
        }
    };

    let shared: Shared =
        Arc::new(Mutex::new(Daemon::new(data_dir, transport.clone(), cfg.keep_awake)));
    let web = match cfg.web_dir.clone() {
        Some(dir) => {
            let tls =
                if cfg.web_tls { Some(web::Tls::generate(&transport.advertised())?) } else { None };
            if let Some(t) = &tls {
                say(format!("web client over https; certificate SHA-256 {}", t.fingerprint));
            }
            let mut d = lock(&shared);
            d.web = Some(state::WebInfo {
                https: tls.is_some(),
                cert: tls.as_ref().map(|t| t.fingerprint.clone()),
            });
            Some(web::WebServe { dir, tls, host: transport.advertised() })
        }
        None => None,
    };
    lock(&shared).web_files = Arc::new(web);
    // Voice fast path, direct mode only: Tor mode must never open UDP.
    let mut udp = None;
    if let (Some(bound), false) = (bound, cfg.no_udp) {
        match tokio::net::UdpSocket::bind(bound).await {
            Ok(sock) => udp = Some(sock),
            Err(e) => say(format!("udp {bound} unavailable ({e}); voice will use tcp")),
        }
    }
    if let Some(opts) = &cfg.radio {
        let label = radio::start(shared.clone(), opts).await.context("--radio")?;
        say(format!("radio: {label}"));
    }
    say(format!("commxd up: {}", transport.label()));

    // Peers, reconnecting and the kill switch; then the clients.
    engine::start(&shared, tcp, udp);
    if let (Some(bound), true) = (bound, cfg.open_port) {
        let net = transport.clone();
        let udp = lock(&shared).node().has_udp();
        tokio::spawn(async move {
            if let Ok(reach) = net.open_port(bound, udp).await {
                eprintln!("{reach}");
            }
        });
        // Its turn first: whoever hosts next waits for the router's answer.
        tokio::task::yield_now().await;
    }
    let net = transport.clone();
    {
        let shared = shared.clone();
        supervise::supervise("control channel", move || {
            ipc_server::serve(shared.clone(), transport.clone(), control.clone())
        });
    }

    tokio::select! {
        () = shutdown => {}
        () = unused(&shared), if cfg.while_needed => {}
    }
    // Going down is a node drop: take our rooms with us, loudly.
    lock(&shared).change(|n| n.end_all("node shut down"));
    tokio::join!(tokio::time::sleep(Duration::from_millis(300)), net.close());
    Ok(())
}
