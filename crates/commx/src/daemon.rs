//! Finding the daemon, or starting one.

use anyhow::{bail, Context, Result};
use commx_core::invite::Invite;
use commx_core::ipc::{IpcEvent, IpcRequest};
use commx_core::local_ipc::{self, Reader, Writer};
use commx_core::secmem::ZLines;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const STARTUP: Duration = Duration::from_secs(20);

/// How a daemon reaches others.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Way {
    Tor,
    Direct,
}

/// Where it is, and how to start it if it isn't.
pub struct Daemon {
    pub endpoint: String,
    pub data_dir: Option<PathBuf>,
    pub socket: Option<String>,
    /// What the user asked for.
    pub way: Option<Way>,
}

impl Daemon {
    /// Connect to the one that runs.
    pub async fn find(&self) -> Result<(Reader, Writer)> {
        local_ipc::connect(&self.endpoint)
            .await
            .with_context(|| format!("no commxd at {}. Plain `commx` starts one.", self.endpoint))
    }

    /// The same, or start one and wait until it's up. `invite`: what we're
    /// about to join.
    pub async fn find_or_start(&self, invite: Option<&str>) -> Result<(Reader, Writer)> {
        if let Ok(found) = local_ipc::connect(&self.endpoint).await {
            return Ok(found);
        }
        let way = match (self.way, needed(invite)?) {
            (Some(Way::Direct), Some(Way::Tor)) => bail!("that invite only works over Tor"),
            (Some(Way::Tor), Some(Way::Direct)) => bail!(
                "that invite has an IP address, which can't be reached from a room over Tor: \
                 use --direct, and the host sees your IP address"
            ),
            (Some(way), _) => way,
            (None, Some(Way::Tor)) => Way::Tor,
            (None, needed) => ask(needed)?,
        };
        if way == Way::Tor && which("tor").is_none() {
            bail!(
                "Tor isn't installed: {TOR_FROM}. Or use --direct, and others see your IP address"
            );
        }
        let mut child = self.spawn(way)?;
        let started = Instant::now();
        loop {
            // One that's still starting may yet fail, so wait for an answer.
            if let Ok((r, mut w)) = local_ipc::connect(&self.endpoint).await {
                crate::send(&mut w, &IpcRequest::Status).await?;
                let mut lines = ZLines::new(r, 1 << 20);
                if let Ok(Some(_)) = lines.next_line().await {
                    return self.find().await;
                }
            }
            if child.try_wait()?.is_some() {
                let mut why = String::new();
                if let Some(mut e) = child.stderr.take() {
                    let _ = e.read_to_string(&mut why);
                }
                bail!("commxd didn't start: {}", why.trim().trim_start_matches("Error: "));
            }
            if started.elapsed() > STARTUP {
                let _ = child.kill();
                bail!("commxd didn't start in time");
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// In the background, where it stays until it has no rooms and nobody
    /// uses it.
    fn spawn(&self, way: Way) -> Result<Child> {
        let exe = beside_us().or_else(|| which("commxd")).context(
            "commxd isn't installed: it comes with commx, and belongs in the same folder",
        )?;
        let mut c = Command::new(exe);
        c.arg("--while-needed");
        if way == Way::Tor {
            c.arg("--tor");
        }
        if let Some(dir) = &self.data_dir {
            c.arg("--data-dir").arg(dir);
        }
        if let Some(at) = &self.socket {
            c.arg("--socket").arg(at);
        }
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // A session of its own, so it outlives this terminal.
            // SAFETY: setsid may be called between fork and exec.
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
        }
        c.spawn().context("start commxd")
    }
}

const TOR_FROM: &str = if cfg!(target_os = "macos") {
    "`brew install tor`"
} else if cfg!(windows) {
    "install-with-tor.cmd in the commx folder brings it"
} else {
    "`sudo apt install tor`, or the same with your package manager"
};

/// The only way this invite works, if there is one.
fn needed(invite: Option<&str>) -> Result<Option<Way>> {
    let Some(code) = invite else { return Ok(None) };
    let addr = Invite::decode(code)?.addr;
    let host = addr.rsplit_once(':').map_or(&*addr, |(h, _)| h);
    Ok(Some(if host.ends_with(".onion") { Way::Tor } else { Way::Direct }))
}

/// Nobody's IP address is given away without a word.
fn ask(needed: Option<Way>) -> Result<Way> {
    if !std::io::stdin().is_terminal() {
        bail!("commxd isn't running. Say how to start it: --tor, or --direct");
    }
    let (question, default) = match needed {
        Some(_) => {
            println!("This invite connects directly: the host will see your IP address.\n");
            ("Join anyway? [y/N] ", None)
        }
        None => {
            println!(
                "How should commx reach the others?\n\n  \
                 1  over Tor. Nobody in a room learns your IP address. It takes a minute to\n     \
                 start, and needs the `tor` program.\n  \
                 2  directly. Everyone in a room can learn your IP address. For friends on\n     \
                 your network or VPN.\n"
            );
            ("Which one? [1] ", Some(Way::Tor))
        }
    };
    print!("{question}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    answer(&line, default).context("nothing started")
}

/// `default` is what Enter means. Without one it's a yes or no.
fn answer(line: &str, default: Option<Way>) -> Option<Way> {
    match (line.trim().to_lowercase().as_str(), default) {
        // Not the end of the input, which is no answer.
        ("", Some(way)) if !line.is_empty() => Some(way),
        ("1", Some(_)) => Some(Way::Tor),
        ("2", Some(_)) | ("y" | "yes", None) => Some(Way::Direct),
        _ => None,
    }
}

/// Is that what the user asked for? One that runs already may have been started
/// in another way.
pub fn check(way: Option<Way>, status: &IpcEvent) -> Result<()> {
    let IpcEvent::Status { listen, .. } = status else { return Ok(()) };
    let runs = if listen.starts_with("tcp ") { Way::Direct } else { Way::Tor };
    match way {
        Some(Way::Tor) if runs != Way::Tor => {
            bail!("commxd runs already, and not over Tor. Stop it first")
        }
        Some(Way::Direct) if runs != Way::Direct => {
            bail!("commxd runs already, over Tor. Stop it first")
        }
        _ => Ok(()),
    }
}

fn exe_in(dir: &Path, name: &str) -> Option<PathBuf> {
    let path = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    path.is_file().then_some(path)
}

/// The one that came with us.
fn beside_us() -> Option<PathBuf> {
    exe_in(std::env::current_exe().ok()?.parent()?, "commxd")
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let found = std::env::split_paths(&path).filter(|d| d.is_absolute());
    found.into_iter().find_map(|d| exe_in(&d, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_answer_shows_our_address() {
        let tor = Some(Way::Tor);
        assert_eq!(answer("\n", tor), tor);
        assert_eq!(answer("1\n", tor), tor);
        assert_eq!(answer(" 2 \r\n", tor), Some(Way::Direct));
        for no in ["", "3\n", "y\n", "12\n"] {
            assert_eq!(answer(no, tor), None, "{no:?}");
        }
        assert_eq!(answer("Y\n", None), Some(Way::Direct));
        for no in ["", "\n", "n\n", "1\n", "2\n"] {
            assert_eq!(answer(no, None), None, "{no:?}");
        }
    }

    #[test]
    fn an_invite_says_how_it_works() {
        let code = |addr: &str| {
            Invite {
                addr: addr.into(),
                host: commx_core::identity::Identity::generate("bob").public(),
                room_id: [1; 16],
                token: [2; 16],
                onion_key: None,
                password: false,
            }
            .encode()
        };
        assert_eq!(needed(None).unwrap(), None);
        assert_eq!(needed(Some(&code("abc.onion:4700"))).unwrap(), Some(Way::Tor));
        for a in ["192.168.1.5:4700", "[2a00::1]:4700", "evil.onion.example.com:1"] {
            assert_eq!(needed(Some(&code(a))).unwrap(), Some(Way::Direct), "{a}");
        }
        assert!(needed(Some("cx1:nonsense")).is_err());
    }
}
