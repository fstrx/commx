//! commxd as a library: the commx node.
//!
//! The desktop `commxd` binary and the Android app both run [`run`]; the only
//! difference is how the UI connects ([`Control`]): a private unix socket /
//! named pipe on desktop, an in-process pipe on Android.

mod admit;
mod call;
mod files;
mod ipc_server;
mod killswitch;
mod lines;
mod net;
mod power;
mod radio;
mod state;
mod udp;
mod web;

pub use files::hand_over;

pub use commx_core::local_ipc::{Reader, Writer};
pub use radio::RadioOpts;

use anyhow::{Context, Result};
use commx_core::local_ipc;
use std::future::Future;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use cxn::supervise;
use cxn::transport::{tor::TorOpts, Transport};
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

fn log(msg: &str) {
    eprintln!("commxd: {msg}");
}

/// Report a panic by where it happened and nothing else. See `cxn::supervise`.
pub fn install_panic_hook() {
    cxn::set_log(log);
    supervise::install_panic_hook();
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

/// Listen for peers. A machine without IPv6 can't do `[::]`; use IPv4 then.
async fn bind_peers(listen: &str) -> Result<TcpListener> {
    let res = match (TcpListener::bind(listen).await, listen.strip_prefix("[::]:")) {
        (Err(_), Some(port)) => TcpListener::bind(format!("0.0.0.0:{port}")).await,
        (res, _) => res,
    };
    res.with_context(|| format!("listen on {listen}"))
}

/// Best guess at our LAN address. A UDP "connect" picks a route without
/// sending anything.
fn guess_ip() -> IpAddr {
    UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.connect("192.0.2.1:9").map(|_| s))
        .and_then(|s| s.local_addr())
        .map(|a| a.ip())
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
}

/// Run the node until `shutdown` resolves, then nuke every room (going down
/// is a node drop) and return.
pub async fn run(cfg: Config, control: Control, shutdown: impl Future<Output = ()>) -> Result<()> {
    cxn::set_log(log);
    let data_dir = cfg.data_dir.clone();
    private_dir(&data_dir)?;
    // First of all: a second daemon here would delete the first one's files.
    let _data_lock = files::lock_data_dir(&data_dir)?;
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
    files::purge_orphans(&data_dir);

    // Try the thing every key will need, so a refusal is known from the start.
    drop(commx_core::secmem::Locked::<32>::random());
    if commx_core::secmem::memory_lock_failed() {
        eprintln!(
            "commxd: can't lock memory (limit too low?): keys may end up in swap. \
             Raise the memlock limit (ulimit -l, LimitMEMLOCK=)."
        );
    }

    // In Tor mode there's no common port: every room listens on its own
    // loopback port that only its onion address leads to.
    let tcp = if cfg.tor { None } else { Some(bind_peers(&cfg.listen).await?) };
    let bound: Option<SocketAddr> = tcp.as_ref().map(|t| t.local_addr()).transpose()?;
    let transport = match bound {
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
        Some(bound) => {
            let advertise = cfg.advertise.clone().unwrap_or_else(|| {
                let ip = if bound.ip().is_unspecified() { guess_ip() } else { bound.ip() };
                SocketAddr::new(ip, bound.port()).to_string()
            });
            Arc::new(Transport::tcp(advertise))
        }
    };

    let (lost_tx, mut lost_rx) = mpsc::unbounded_channel();
    let shared: Shared =
        Arc::new(Mutex::new(Daemon::new(data_dir, transport.clone(), cfg.keep_awake, lost_tx)));
    let web = match cfg.web_dir.clone() {
        Some(dir) => {
            let tls =
                if cfg.web_tls { Some(web::Tls::generate(&transport.advertised())?) } else { None };
            if let Some(t) = &tls {
                eprintln!("web client over https; certificate SHA-256 {}", t.fingerprint);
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
    if let (Some(bound), false) = (bound, cfg.no_udp) {
        match tokio::net::UdpSocket::bind(bound).await {
            Ok(sock) => lock(&shared).udp_out = Some(udp::start(shared.clone(), sock)),
            Err(e) => eprintln!("udp {bound} unavailable ({e}); voice will use tcp"),
        }
    }
    if let Some(opts) = &cfg.radio {
        let label = radio::start(shared.clone(), opts).await.context("--radio")?;
        eprintln!("radio: {label}");
    }
    eprintln!("commxd up: {}", transport.label());

    // Core service loops run supervised: if one dies it's restarted, and the
    // daemon (with every room on it) keeps going. See supervise.rs.
    if let Some(tcp) = tcp {
        let (shared, transport) = (shared.clone(), transport.clone());
        let tcp = Arc::new(tcp);
        supervise::supervise("peer listener", move || {
            net::accept_loop(shared.clone(), transport.clone(), tcp.clone(), None)
        });
    }
    {
        let (shared, transport) = (shared.clone(), transport.clone());
        tokio::spawn(async move {
            while let Some(id) = lost_rx.recv().await {
                tokio::spawn(net::reconnect(shared.clone(), transport.clone(), id));
            }
        });
    }
    {
        let (shared, transport) = (shared.clone(), transport.clone());
        supervise::supervise("control channel", move || {
            ipc_server::serve(shared.clone(), transport.clone(), control.clone())
        });
    }
    {
        let shared = shared.clone();
        supervise::supervise("kill-switch ticker", move || {
            let shared = shared.clone();
            async move {
                let mut t = tokio::time::interval(Duration::from_secs(1));
                loop {
                    t.tick().await;
                    lock(&shared).tick();
                }
            }
        });
    }

    shutdown.await;
    // Going down is a node drop: take our rooms with us, loudly.
    lock(&shared).nuke_all("node shut down");
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(())
}
