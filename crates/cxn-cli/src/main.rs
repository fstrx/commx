//! cxn: share what runs on your machine with people you trust.
//!
//! A node runs in the background and holds the networks. The commands talk to
//! it over a private socket.

mod ask;
mod browser;
mod serve;

// Every freed heap block is wiped, so keys and invites don't outlive their use.
#[global_allocator]
static ALLOC: commx_core::secmem::ZeroizingAlloc = commx_core::secmem::ZeroizingAlloc;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use commx_core::local_ipc;
use commx_core::secmem::ZLines;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

use ask::{Answer, Ask, Expose, New};

/// For a node started in the background to be up.
const STARTUP: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(
    name = "cxn",
    version,
    about = "Small private networks between people who trust each other"
)]
struct Cli {
    /// Where the node's socket lives (and Tor's files, with Tor). Nothing else
    /// is written.
    #[arg(long, global = true, env = "CXN_DIR", hide_env = true)]
    dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Host a new network, and print an invite to it.
    New {
        name: String,
        /// What the others will call you.
        #[arg(long = "as", env = "CXN_NAME")]
        alias: Option<String>,
        /// Ask before letting anyone in, invite or not (`cxn watch`, `cxn admit`).
        #[arg(long)]
        approve: bool,
        /// End it for everyone when any member drops out, not only you.
        #[arg(long)]
        any_member_ends_it: bool,
        /// Connect directly to members who allow it too, not through the host.
        /// They learn your IP address, and you theirs. Over Tor nobody does,
        /// and it's on anyway.
        #[arg(long)]
        direct: bool,
        /// With Tor: let members who say the same, and the host, learn your IP
        /// address, and learn theirs, so that you can connect without Tor in
        /// between. Both ends need IPv6, or `cxn start --stun`.
        #[arg(long)]
        show_ip: bool,
        /// Ask your router to let people from the internet in, until the node
        /// stops. Invites then have your address.
        #[arg(long)]
        open_port: bool,
    },
    /// Join a network.
    Join {
        /// The invite. Leave it out to be asked for it: other users of this
        /// machine can see what's on a command line.
        invite: Option<String>,
        #[arg(long = "as", env = "CXN_NAME")]
        alias: Option<String>,
        /// Your own name for the network.
        #[arg(long)]
        call: Option<String>,
        /// Connect directly to members who allow it too, not through the host.
        /// They learn your IP address, and you theirs. Over Tor nobody does,
        /// and it's on anyway.
        #[arg(long)]
        direct: bool,
        /// With Tor: let members who say the same, and the host, learn your IP
        /// address, and learn theirs, so that you can connect without Tor in
        /// between. Both ends need IPv6, or `cxn start --stun`.
        #[arg(long)]
        show_ip: bool,
    },
    /// Make an invite to a network you host.
    Invite {
        net: Option<String>,
        /// How many people can use it.
        #[arg(long)]
        uses: Option<u32>,
        /// How long it's good for: 90s, 10m, 2h, 1d.
        #[arg(long = "for", value_parser = duration)]
        time: Option<u64>,
    },
    /// Let in someone who's waiting.
    Admit {
        name: String,
        #[arg(long = "in")]
        net: Option<String>,
    },
    /// Turn away someone who's waiting.
    Deny {
        name: String,
        #[arg(long = "in")]
        net: Option<String>,
    },
    /// Take someone out of a network you host.
    Remove {
        /// `bob.lounge`
        who: String,
        /// Don't let that key back in.
        #[arg(long)]
        ban: bool,
    },
    /// Leave a network. If you host it, it ends for everyone.
    Leave { net: String },
    /// Call a network something else on this machine.
    Rename { net: String, to: String },
    /// Connect directly to members who allow it too, instead of through the
    /// host: faster, and the host doesn't see how much you say to each other.
    /// But they learn your IP address, and you theirs. Over Tor nobody does,
    /// and it's on from the start.
    Direct {
        net: Option<String>,
        /// Everything through the host again. Cuts what's open on direct links.
        #[arg(long)]
        off: bool,
        /// With Tor: let members who say the same, and the host, learn your IP
        /// address, and learn theirs, so that you can connect without Tor in
        /// between. Both ends need IPv6, or `cxn start --stun`. `cxn direct`
        /// without this takes it back.
        #[arg(long, conflicts_with = "off")]
        show_ip: bool,
    },
    /// Show your networks, or what someone shares with you.
    Ls {
        /// `bob.lounge`
        who: Option<String>,
        /// With key addresses.
        #[arg(long, short)]
        long: bool,
    },
    /// Show the number to compare with someone, to be sure it's them.
    Verify {
        who: String,
        /// It was the same on their screen.
        #[arg(long)]
        matches: bool,
        /// Forget that.
        #[arg(long, conflicts_with = "matches")]
        forget: bool,
    },
    /// Let members use a program on this machine, until the network ends.
    Expose {
        /// The local port it listens on.
        port: u16,
        /// What the others see it called.
        #[arg(long = "as")]
        name: Option<String>,
        /// The port the others use, if not the same.
        #[arg(long = "port")]
        remote: Option<u16>,
        /// Only for this member; repeat for more.
        #[arg(long)]
        to: Vec<String>,
        #[arg(long = "in")]
        net: Option<String>,
        /// DANGER: lead to this IP address instead of this machine. That opens
        /// a piece of your own network to the members.
        #[arg(long, value_name = "IP")]
        elsewhere: Option<String>,
        #[command(flatten)]
        udp: Udp,
    },
    /// Stop sharing a port.
    Unexpose {
        /// The one the others use.
        port: u16,
        /// It's a UDP port.
        #[arg(long)]
        udp: bool,
        #[arg(long = "in")]
        net: Option<String>,
    },
    /// Open a website a member shares, in a browser window of its own that can
    /// reach nothing but cxn: not this machine, not your network, not the
    /// internet. It forgets everything when it's closed.
    Open {
        /// `bob.lounge` or `bob.lounge:8080`
        target: String,
        /// The browser to use: Chrome or one built on it, or Firefox [default:
        /// the first one found]
        #[arg(long, env = "CXN_BROWSER")]
        browser: Option<PathBuf>,
    },
    /// Make someone's port a port of this machine, until Ctrl-C.
    Map {
        /// `bob.lounge:27015`
        target: String,
        /// The local port [default: the same, or any if it's taken]
        #[arg(long)]
        local: Option<u16>,
        #[command(flatten)]
        udp: Udp,
    },
    /// Who is behind a connection to an exposed program? It only sees
    /// 127.0.0.1 and a source port.
    Who {
        port: u16,
        /// It's a UDP port.
        #[arg(long)]
        udp: bool,
    },
    /// Start the SOCKS5 proxy, and print settings for programs that use one:
    /// `eval "$(cxn env)"`. It leads to cxn names only.
    Env,
    /// Print what happens in your networks.
    Watch,
    /// Start the node by hand, to choose how. `new` and `join` do it
    /// themselves otherwise.
    Start(Start),
    /// Leave every network and stop the node.
    Stop,
}

/// For a UDP port rather than a TCP one.
#[derive(Args)]
struct Udp {
    /// It's a UDP port, as most games use.
    #[arg(long)]
    udp: bool,
    /// How many milliseconds what we send is worth having: 50, 100, 250 or
    /// 1000. If it has to wait longer on the way, it's dropped.
    #[arg(long, value_name = "MS", requires = "udp", default_value = "100",
          value_parser = ask::Life::parse)]
    life: ask::Life,
}

impl Udp {
    fn life(self) -> Option<ask::Life> {
        self.udp.then_some(self.life)
    }
}

#[derive(Args, Default)]
pub struct Start {
    /// Address to accept members on, for networks you host.
    #[arg(long, default_value = serve::DEFAULT_LISTEN)]
    listen: String,
    /// Address to put in invites, if others reach you at another one (a
    /// forwarded port, say).
    #[arg(long)]
    advertise: Option<String>,
    /// Ask your router to let people from the internet in, for the networks
    /// you host, until the node stops. Invites then have your address.
    #[arg(long)]
    open_port: bool,
    /// Do everything over Tor: nobody learns your IP address, and no port has
    /// to be open. Needs `tor` installed.
    #[arg(long, conflicts_with_all = ["listen", "advertise", "open_port"])]
    tor: bool,
    #[arg(long, default_value = "tor", requires = "tor")]
    tor_bin: String,
    /// Reach Tor through this bridge, where Tor is blocked; repeat for more.
    #[arg(long, requires = "tor")]
    tor_bridge: Vec<String>,
    /// Plugin a bridge needs, e.g. `obfs4 exec /usr/bin/obfs4proxy`.
    #[arg(long, requires = "tor_bridge")]
    tor_transport: Vec<String>,
    /// To get direct links through more routers, ask this server where you're
    /// seen on the internet (STUN), like `stun.example.com` or
    /// `192.0.2.1:3478`. Whoever runs it learns your IP address and when you
    /// try, also with `--tor`. Nobody is asked unless you use `--direct` or
    /// `--show-ip`.
    #[arg(long, value_name = "SERVER")]
    stun: Option<String>,
    /// Let other users of this machine use the ports of `map` and `env` too.
    #[arg(long)]
    any_local_user: bool,
    /// Stay in this terminal.
    #[arg(long)]
    foreground: bool,
    /// Stop when the last network is gone.
    #[arg(long, hide = true)]
    while_needed: bool,
}

/// 90s, 10m, 2h, 1d, in seconds.
fn duration(s: &str) -> Result<u64, String> {
    let bad = || "use something like 90s, 10m, 2h or 1d".to_string();
    let at = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let unit = match &s[at..] {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return Err(bad()),
    };
    s[..at].parse::<u64>().ok().and_then(|n| n.checked_mul(unit)).ok_or_else(bad)
}

/// One socket or pipe per directory.
pub fn endpoint(dir: &Path) -> String {
    if cfg!(windows) {
        let tag = blake3::hash(dir.to_string_lossy().as_bytes());
        format!(r"\\.\pipe\cxn-{}", &tag.to_hex()[..16])
    } else {
        dir.join("cxn.sock").to_string_lossy().into_owned()
    }
}

fn default_dir() -> PathBuf {
    directories::ProjectDirs::from("", "", "cxn")
        .map(|p| p.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".cxn"))
}

/// Ask on the terminal. Without one, the first line of stdin.
fn prompt(what: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        eprint!("{what}: ");
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let line = line.trim();
    if line.is_empty() {
        bail!("{what}?");
    }
    Ok(line.to_string())
}

fn alias(given: Option<String>) -> Result<String> {
    match given {
        Some(a) => Ok(a),
        None if std::io::stdin().is_terminal() => prompt("What should the others call you"),
        None => bail!("what should the others call you? Use --as NAME"),
    }
}

fn main() -> ExitCode {
    for (step, err) in commx_core::secmem::harden_process() {
        eprintln!("cxn: hardening failed: {step}: {err}");
    }
    let cli = Cli::parse();
    let run = async {
        let dir = cli.dir.clone().unwrap_or_else(default_dir);
        command(cli.cmd, &dir).await
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cxn: {e}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(run);
    // Something may still wait for a line on stdin.
    rt.shutdown_background();
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cxn: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn command(cmd: Cmd, dir: &Path) -> Result<()> {
    let mut with = None;
    let (ask, start) = match cmd {
        Cmd::Start(s) if s.foreground => return serve::run(s, dir).await,
        Cmd::Start(s) => {
            if local_ipc::connect(&endpoint(dir)).await.is_ok() {
                bail!("the node is already running (`cxn stop` stops it)");
            }
            launch(dir, &std::env::args().skip(1).collect::<Vec<_>>()).await?;
            if s.open_port {
                ask(dir, Ask::OpenPort, None).await?;
            }
            return ask(dir, Ask::List { who: None, long: false }, None).await;
        }
        Cmd::New { name, alias: a, approve, any_member_ends_it, direct, show_ip, open_port } => {
            let alias = alias(a)?;
            (
                Ask::New(New {
                    name,
                    alias,
                    approve,
                    any_member_ends_it,
                    direct,
                    show_ip,
                    open_port,
                }),
                true,
            )
        }
        Cmd::Join { invite, alias: a, call, direct, show_ip } => {
            let invite = match invite {
                Some(i) if i != "-" => i,
                _ => prompt("Invite")?,
            };
            (Ask::Join { invite, alias: alias(a)?, call, direct, show_ip }, true)
        }
        Cmd::Invite { net, uses, time } => (Ask::Invite { net, uses, secs: time }, false),
        Cmd::Admit { name, net } => (Ask::Let { name, net, yes: true }, false),
        Cmd::Deny { name, net } => (Ask::Let { name, net, yes: false }, false),
        Cmd::Remove { who, ban } => (Ask::Remove { who, ban }, false),
        Cmd::Leave { net } => (Ask::Leave { net }, false),
        Cmd::Rename { net, to } => (Ask::Rename { net, to }, false),
        Cmd::Direct { net, off, show_ip } => (Ask::Direct { net, yes: !off, show_ip }, false),
        Cmd::Ls { who, long } => (Ask::List { who, long }, false),
        Cmd::Verify { who, matches, forget } => {
            (Ask::Verify { who, matches: (matches || forget).then_some(matches) }, false)
        }
        Cmd::Expose { port, name, remote, to, net, elsewhere, udp } => {
            let udp = udp.life();
            (Ask::Expose(Expose { port, name, remote, to, net, elsewhere, udp }), false)
        }
        Cmd::Unexpose { port, net, udp } => (Ask::Unexpose { port, net, udp }, false),
        Cmd::Map { target, local, udp } => (Ask::Map { target, local, udp: udp.life() }, false),
        Cmd::Open { target, browser } => {
            with = Some(browser::Browser::find(browser)?);
            (Ask::Open { target }, false)
        }
        Cmd::Who { port, udp } => (Ask::Who { port, udp }, false),
        Cmd::Env => (Ask::Env, false),
        Cmd::Watch => (Ask::Watch, false),
        Cmd::Stop => (Ask::Stop, false),
    };
    if start && local_ipc::connect(&endpoint(dir)).await.is_err() {
        let mut args = vec!["start".to_string(), "--while-needed".to_string()];
        args.extend(["--dir".to_string(), dir.to_string_lossy().into_owned()]);
        launch(dir, &args).await?;
    }
    let stop = matches!(ask, Ask::Stop);
    self::ask(dir, ask, with).await?;
    // It says goodbye to everyone first.
    while stop && local_ipc::connect(&endpoint(dir)).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    Ok(())
}

/// On Windows a new process gets every handle that may be handed down, whatever
/// its own output is. Ours may be a pipe, and whoever reads from it would wait
/// for the node to end, not only for us.
#[cfg(windows)]
fn keep_our_output() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
    let ours = [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ];
    for h in ours {
        // SAFETY: changes a flag of a handle we own. If there's none, it fails
        // and nothing happens.
        unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) };
    }
}

/// Run ourselves in the background, and wait until it answers.
async fn launch(dir: &Path, args: &[String]) -> Result<()> {
    let mut c = std::process::Command::new(std::env::current_exe()?);
    c.args(args).arg("--foreground");
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null());
    c.stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // A session of its own, so it outlives this terminal.
        unsafe {
            c.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        keep_our_output();
    }
    let mut child = c.spawn().context("start the node")?;
    let started = Instant::now();
    loop {
        if is_up(dir).await {
            return Ok(());
        }
        if child.try_wait()?.is_some() {
            let mut why = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut e, &mut why);
            }
            bail!("the node didn't start: {}", why.trim().trim_start_matches("cxn: "));
        }
        if started.elapsed() > STARTUP {
            let _ = child.kill();
            bail!("the node didn't start in time");
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// Is there a node that answers? One that's still starting may yet fail, and
/// then we want to say why.
async fn is_up(dir: &Path) -> bool {
    let Ok((r, mut w)) = local_ipc::connect(&endpoint(dir)).await else { return false };
    let Ok(mut line) = serde_json::to_vec(&Ask::Up) else { return false };
    line.push(b'\n');
    w.write_all(&line).await.is_ok()
        && matches!(ZLines::new(r, 1 << 10).next_line().await, Ok(Some(_)))
}

async fn ask(dir: &Path, ask: Ask, with: Option<browser::Browser>) -> Result<()> {
    let Ok((r, mut w)) = local_ipc::connect(&endpoint(dir)).await else {
        bail!("no node is running; `cxn new` or `cxn join` starts one");
    };
    let mut line = serde_json::to_vec(&ask)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut lines = ZLines::new(r, 1 << 20);
    let mut window = None;
    loop {
        let line = tokio::select! {
            line = lines.next_line() => line?,
            res = browser::closed(&mut window) => return res,
        };
        let Some(line) = line else { bail!("the node stopped") };
        match serde_json::from_slice(&line)? {
            // Whoever reads this may have stopped (`| head`): not our problem.
            Answer::Say(s) => drop(writeln!(std::io::stdout(), "{s}")),
            Answer::Note(s) => eprintln!("{s}"),
            Answer::Fail(why) => bail!(why),
            Answer::Done => return Ok(()),
            Answer::Browse { proxy, page, site } => {
                let b = with.as_ref().context("no browser was asked for")?;
                window = Some(b.open(dir, proxy, &page)?);
                eprintln!(
                    "{site} is in a {} window of its own. Quit it, or press Ctrl-C here, when \
                     you're done.",
                    b.name()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        assert_eq!(duration("90s"), Ok(90));
        assert_eq!(duration("2h"), Ok(7200));
        for bad in ["", "5", "h", "-1h", "1w", "99999999999999999d"] {
            assert!(duration(bad).is_err(), "{bad}");
        }
    }
}
