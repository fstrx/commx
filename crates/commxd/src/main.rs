//! commxd: the commx node daemon. Runs in the background, holds keys and
//! rooms in memory, talks to peers over Noise and to the local TUI over a
//! private unix socket (Windows: named pipe). All logic lives in the library.

// Every freed heap block is wiped, so plaintext doesn't outlive its use.
#[global_allocator]
static ALLOC: commx_core::secmem::ZeroizingAlloc = commx_core::secmem::ZeroizingAlloc;

use anyhow::Result;
use clap::Parser;
use commx_core::local_ipc;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "commxd", version, about = "commx node daemon")]
struct Args {
    /// Where encrypted alias files live (nothing else is ever written).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Control endpoint: socket path, or pipe name on Windows [default: per data dir]
    #[arg(long)]
    socket: Option<String>,
    /// Address to accept peers on.
    #[arg(long, default_value = commxd::DEFAULT_LISTEN)]
    listen: String,
    /// Address put in invites, if peers reach you differently (port forward, Tailscale IP...).
    #[arg(long)]
    advertise: Option<String>,
    /// Ask the router to let people from the internet in, for the rooms you
    /// host, until the daemon stops. Invites then have your address.
    #[arg(long, conflicts_with = "tor")]
    open_port: bool,
    /// Don't hold a sleep inhibitor while rooms are live.
    #[arg(long)]
    no_keep_awake: bool,
    /// Route everything over Tor: each room gets its own onion address and
    /// peers never see your IP. Launches a private tor process.
    #[arg(long)]
    tor: bool,
    /// tor executable to launch in --tor mode.
    #[arg(long, default_value = "tor")]
    tor_bin: String,
    /// Reach Tor through this bridge, where Tor is blocked. The line as given
    /// by https://bridges.torproject.org; repeat for several.
    #[arg(long, requires = "tor")]
    tor_bridge: Vec<String>,
    /// Plugin a bridge needs, e.g. `obfs4 exec /usr/bin/obfs4proxy`.
    #[arg(long, requires = "tor_bridge")]
    tor_transport: Vec<String>,
    /// Serve the browser client from this directory, so friends can join
    /// rooms from a web browser (members only). That's over HTTPS, with a
    /// self-signed certificate made fresh each run: friends see a warning
    /// once, and the fingerprint is shown with invites. With --tor it's plain
    /// http, since the onion address protects it already.
    #[arg(long)]
    web: Option<PathBuf>,
    /// HTTPS with --tor too. Without --tor it's the default.
    #[arg(long, requires = "web")]
    web_tls: bool,
    /// Serve the browser client without HTTPS, for example behind a proxy that
    /// adds it. Otherwise anyone on the way can change the page's code, and
    /// with it read everything.
    #[arg(long, requires = "web", conflicts_with = "web_tls")]
    web_http: bool,
    /// Don't use the UDP voice fast path (e.g. UDP is blocked); calls use TCP.
    #[arg(long)]
    no_udp: bool,
    /// Radio link that rooms can move onto with /radio (text only), e.g.
    /// `rnode:/dev/ttyACM0,region=eu868` (or us915, au915, in865, or
    /// `freq=869525000`; also sf=, bw=, cr=, txp=), or, to simulate one,
    /// `udp:127.0.0.1:4801,peer=127.0.0.1:4802,loss=0.1`.
    #[arg(long)]
    radio: Option<String>,
    /// Share of airtime the radio may use, in percent [default: the region's
    /// limit, or 1 without a region]. Check the rules where you are.
    #[arg(long, requires = "radio")]
    radio_budget: Option<f64>,
    /// Kill-switch grace window for rooms on the radio, in seconds.
    #[arg(long, default_value_t = 1200, requires = "radio")]
    radio_grace: u64,
    /// Stop when the last client has gone and there are no rooms left.
    #[arg(long, hide = true)]
    while_needed: bool,
    /// Windows: relaunch in the background with no console window.
    #[cfg(windows)]
    #[arg(long)]
    detach: bool,
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let (mut close, mut shutdown, mut logoff) =
            (windows::ctrl_close()?, windows::ctrl_shutdown()?, windows::ctrl_logoff()?);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = close.recv() => {}
            _ = shutdown.recv() => {}
            _ = logoff.recv() => {}
        }
    }
    Ok(())
}

/// Re-run ourselves without `--detach`, with no console, and exit.
#[cfg(windows)]
fn detach() -> Result<()> {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let args: Vec<String> = std::env::args().skip(1).filter(|a| a != "--detach").collect();
    std::process::Command::new(std::env::current_exe()?)
        .args(args)
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    for (step, err) in commx_core::secmem::harden_process() {
        commxd::say(format!("commxd: hardening failed: {step}: {err}"));
    }
    commxd::install_panic_hook();
    let args = Args::parse();
    #[cfg(windows)]
    if args.detach {
        return detach();
    }
    let data_dir = args.data_dir.unwrap_or_else(commx_core::default_data_dir);
    let endpoint = args.socket.clone().unwrap_or_else(|| local_ipc::default_endpoint(&data_dir));
    let cfg = commxd::Config {
        data_dir,
        listen: args.listen,
        advertise: args.advertise,
        open_port: args.open_port,
        keep_awake: !args.no_keep_awake,
        tor: args.tor,
        tor_bin: args.tor_bin,
        tor_bridges: args.tor_bridge,
        tor_transports: args.tor_transport,
        no_udp: args.no_udp,
        while_needed: args.while_needed,
        web_dir: args.web,
        web_tls: args.web_tls || !(args.tor || args.web_http),
        radio: args.radio.map(|link| commxd::RadioOpts {
            link,
            budget_pct: args.radio_budget,
            grace_secs: args.radio_grace,
        }),
    };
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Err(e) = shutdown_signal().await {
            commxd::say(format!("commxd: signal handling unavailable: {e}"));
            return std::future::pending::<()>().await;
        }
        let _ = stop_tx.send(());
    });
    commxd::run(cfg, commxd::Control::Endpoint(endpoint), async {
        let _ = stop_rx.await;
    })
    .await
}
