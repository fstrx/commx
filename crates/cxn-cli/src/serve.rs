//! The node in the background, and what it does for each command.

use anyhow::{bail, Context, Result};
use commx_core::local_ipc;
use commx_core::secmem::ZLines;
use commx_core::text::clean;
use cxn::{Allow, Exposed, Happening, Identity, Member, Net, Node, Options, Socks, Target};
use std::collections::HashSet;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{broadcast, Notify};

use crate::ask::{Answer, Ask, Expose, Life, New};
use crate::{endpoint, Start};

/// Fixed, so a router can forward it.
pub const DEFAULT_LISTEN: &str = if cfg!(windows) { "0.0.0.0:4790" } else { "[::]:4790" };
const SOCKS_PORT: u16 = 4780;
/// A node nobody asked for by hand stops after this long without a network.
const UNUSED: Duration = Duration::from_secs(60);
/// Things to tell the user that nobody has read yet.
const MAX_NEWS: usize = 100;

/// Programs that trust whoever can reach them, or are too valuable to share
/// by accident.
const SENSITIVE: &[(u16, &str)] = &[
    (22, "SSH: members can try passwords and keys on this machine"),
    (139, "Windows file sharing"),
    (445, "Windows file sharing"),
    (2375, "the Docker API: whoever reaches it owns this machine"),
    (2376, "the Docker API: whoever reaches it owns this machine"),
    (3306, "a MySQL database"),
    (3389, "Remote Desktop"),
    (5432, "a PostgreSQL database"),
    (5900, "screen sharing"),
    (6379, "a Redis database, which usually asks for no password"),
    (9200, "Elasticsearch, which usually asks for no password"),
    (11211, "memcached, which asks for no password"),
    (27017, "a MongoDB database, which often asks for no password"),
];

const SENSITIVE_UDP: &[(u16, &str)] = &[
    (53, "a DNS server: members can look up names in your own network"),
    (69, "TFTP, which hands files to anyone"),
    (161, "SNMP, which often tells anyone about this machine"),
    (2049, "a network file system"),
    (3389, "Remote Desktop"),
    (11211, "memcached, which asks for no password"),
];

fn log(msg: &str) {
    // Nobody may be there to read it, which isn't worth a panic.
    let _ = writeln!(std::io::stderr(), "cxn: {msg}");
}

struct Shown {
    net: Net,
    port: u16,
    udp: bool,
    name: String,
    /// Where it leads, and who may use it.
    what: String,
    _exposed: Exposed,
}

struct Served {
    node: Node,
    shown: Mutex<Vec<Shown>>,
    socks: tokio::sync::Mutex<Option<Socks>>,
    news: broadcast::Sender<String>,
    /// What the next command prints first.
    unread: Mutex<Vec<String>>,
    busy: AtomicUsize,
    stop: Notify,
}

fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub async fn run(s: Start, dir: &Path) -> Result<()> {
    cxn::set_log(log);
    cxn::engine::supervise::install_panic_hook();
    // One that was there may be for others too. What we put in it is private
    // either way.
    if !dir.is_dir() {
        private_dir(dir)?;
    }
    // First of all: this is also what keeps a second node out.
    let mut control = local_ipc::Listener::bind(&endpoint(dir)).context("the node's socket")?;
    drop(commx_core::secmem::Locked::<32>::random());
    if commx_core::secmem::memory_lock_failed() {
        log("can't lock memory (limit too low?): keys may end up in swap");
    }

    let mut b = Node::builder();
    if s.tor {
        let tor = dir.join("tor");
        private_dir(&tor)?;
        let opts =
            cxn::TorOpts { bin: s.tor_bin, bridges: s.tor_bridge, transports: s.tor_transport };
        b = b.tor(opts, tor);
    } else {
        b = b.listen(s.listen);
        if let Some(a) = s.advertise {
            b = b.advertise(a);
        }
    }
    if let Some(server) = s.stun {
        b = b.stun(server);
    }
    if s.any_local_user {
        b = b.any_local_user();
    }
    let served = Arc::new(Served {
        node: b.start().await?,
        shown: Mutex::default(),
        socks: tokio::sync::Mutex::default(),
        news: broadcast::channel(256).0,
        unread: Mutex::default(),
        busy: AtomicUsize::new(0),
        stop: Notify::new(),
    });
    log(&format!("up: {}", served.node.status()));
    if s.open_port {
        let node = served.node.clone();
        tokio::spawn(async move {
            match node.open_port().await {
                Ok(reach) => log(&reach.to_string()),
                Err(e) => log(&format!("{e:#}")),
            }
        });
        // Its turn first: whoever hosts next waits for the router's answer.
        tokio::task::yield_now().await;
    }

    let commands = async {
        loop {
            match control.accept().await {
                Ok((r, w)) => {
                    let served = served.clone();
                    tokio::spawn(async move { served.client(r, w).await });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    };
    tokio::select! {
        () = commands => {}
        () = served.stop.notified() => {}
        () = served.unused(), if s.while_needed => {}
        res = shutdown_signal() => res?,
    }
    served.node.clone().close().await;
    // Last, since `cxn stop` waits for it.
    drop(control);
    Ok(())
}

fn private_dir(p: &Path) -> Result<()> {
    std::fs::create_dir_all(p).with_context(|| format!("create {}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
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

/// Counts as busy while it's there.
struct Busy<'a>(&'a AtomicUsize);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Where answers to one command go.
struct Out(local_ipc::Writer);

impl Out {
    async fn put(&mut self, a: Answer) -> Result<()> {
        let mut line = serde_json::to_vec(&a)?;
        line.push(b'\n');
        Ok(self.0.write_all(&line).await?)
    }

    async fn say(&mut self, s: impl Into<String>) -> Result<()> {
        self.put(Answer::Say(s.into())).await
    }

    async fn note(&mut self, s: impl Into<String>) -> Result<()> {
        self.put(Answer::Note(s.into())).await
    }
}

/// The same for one and for many.
fn list(names: impl IntoIterator<Item = String>) -> String {
    names.into_iter().map(|n| clean(&n)).collect::<Vec<_>>().join(", ")
}

/// The engine grew up in a chat program, and still talks like one.
fn plain(s: &str) -> String {
    s.replace("nuked the room", "ended it").replace("room", "network")
}

/// `bob.lounge:8080`
fn split_port(target: &str) -> Result<(&str, u16)> {
    let split = target.rsplit_once(':').and_then(|(h, p)| Some((h, p.parse().ok()?)));
    split.with_context(|| format!("'{}' needs a port, as in bob.lounge:8080", clean(target)))
}

impl Served {
    /// Until there's been nothing to do for a while.
    async fn unused(&self) {
        let mut since = Instant::now();
        while since.elapsed() < UNUSED {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if self.busy.load(Ordering::Relaxed) > 0 || !self.node.networks().is_empty() {
                since = Instant::now();
            }
        }
    }

    async fn client(self: Arc<Self>, r: local_ipc::Reader, w: local_ipc::Writer) {
        self.busy.fetch_add(1, Ordering::Relaxed);
        let _busy = Busy(&self.busy);
        let (mut lines, mut out) = (ZLines::new(r, 1 << 20), Out(w));
        let Ok(Some(line)) = lines.next_line().await else { return };
        let Ok(ask) = serde_json::from_slice::<Ask>(&line) else { return };
        if matches!(ask, Ask::Up) {
            // Not the place for news: nobody would see it.
            return drop(out.put(Answer::Done).await);
        }
        // They say nothing more, so the next thing is that they're gone.
        let gone = async { while let Ok(Some(_)) = lines.next_line().await {} };
        let done = async {
            let unread = std::mem::take(&mut *hold(&self.unread));
            for n in unread {
                out.note(n).await?;
            }
            let last = match self.answer(ask, &mut out).await {
                Ok(()) => Answer::Done,
                Err(e) => Answer::Fail(plain(&format!("{e:#}"))),
            };
            out.put(last).await
        };
        tokio::select! {
            () = gone => {}
            _ = done => {}
        }
    }

    /// The one that's meant, if it's clear.
    fn net(&self, label: Option<&str>) -> Result<Net> {
        if let Some(l) = label {
            return self
                .node
                .network(l)
                .with_context(|| format!("you're not in a network called '{}'", clean(l)));
        }
        let mut all = self.node.networks();
        match all.len() {
            0 => bail!("you're not in any network"),
            1 => Ok(all.remove(0)),
            _ => bail!("which network? You're in {}", list(all.iter().map(|n| n.label()))),
        }
    }

    /// Follow a network for as long as it's there.
    fn follow(self: &Arc<Self>, net: Net) {
        let me = self.clone();
        let mut events = net.events();
        tokio::spawn(async move {
            loop {
                let label = net.label();
                match events.recv().await {
                    Ok(h) => me.happened(&label, h),
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            hold(&me.shown).retain(|s| s.net != net);
        });
    }

    fn happened(&self, label: &str, h: Happening) {
        // `later`: the next command has to show it, if nobody is watching.
        let (what, later) = match h {
            Happening::Joined { name } => (format!("{} joined", clean(&name)), false),
            Happening::Left { name } => (format!("{} left", clean(&name)), false),
            Happening::Away { name } => (format!("{} lost their connection", clean(&name)), false),
            Happening::Back { name } => (format!("{} is back", clean(&name)), false),
            Happening::Lost => ("lost the connection to the host; trying again".into(), false),
            Happening::Reconnected => ("connected again".into(), false),
            Happening::ListsDiffer { name } => {
                let n = clean(&name);
                let w = format!(
                    "WARNING: you and {n} were told different things about who is in here. The \
                     host may be lying to you, or {n} is. Compare numbers with `cxn verify`."
                );
                (w, true)
            }
            Happening::Knock { name, fingerprint } => {
                let n = clean(&name);
                let w = format!(
                    "{n} wants to come in (key {}): cxn admit {n} --in {label}",
                    clean(&fingerprint)
                );
                (w, true)
            }
            // No news to whoever typed it.
            Happening::Ended { reason } => {
                (format!("ended: {}", plain(&clean(&reason))), reason != "you left")
            }
            _ => return,
        };
        let line = format!("{label}: {what}");
        if self.news.send(line.clone()).is_err() && later {
            let mut u = hold(&self.unread);
            if u.len() < MAX_NEWS {
                u.push(line);
            }
        }
    }

    async fn answer(self: &Arc<Self>, ask: Ask, out: &mut Out) -> Result<()> {
        match ask {
            Ask::Up => Ok(()),
            Ask::New(New {
                name,
                alias,
                approve,
                any_member_ends_it,
                direct,
                show_ip,
                open_port,
            }) => {
                self.may_show(show_ip)?;
                let mut o = Options::new(name);
                o.approve = approve;
                o.any_member_ends_it = any_member_ends_it;
                self.ready(out).await?;
                if open_port {
                    self.open_port(out).await?;
                }
                let net = self.node.create(Identity::generate(alias), o).await?;
                if direct {
                    net.allow_direct(true);
                }
                self.show_ip(&net, show_ip, out).await?;
                self.follow(net.clone());
                out.note(format!("{} is up, at {}", net.label(), self.node.status())).await?;
                self.invite(&net, None, None, out).await
            }
            Ask::OpenPort => self.open_port(out).await,
            Ask::Join { invite, alias, call, direct, show_ip } => {
                self.may_show(show_ip)?;
                self.ready(out).await?;
                let (tx, mut waiting) = tokio::sync::mpsc::unbounded_channel();
                let me = Identity::generate(alias);
                let join = self.node.join_with(me, invite.trim(), None, || {
                    let _ = tx.send(());
                });
                tokio::pin!(join);
                let net = loop {
                    tokio::select! {
                        net = &mut join => break net?,
                        Some(()) = waiting.recv() => {
                            out.note("waiting for the host to let you in").await?;
                        }
                    }
                };
                if direct {
                    net.allow_direct(true);
                }
                self.show_ip(&net, show_ip, out).await?;
                self.follow(net.clone());
                if let Some(call) = call {
                    if let Err(e) = net.rename(&call) {
                        out.note(format!("it's called {} here: {e}", net.label())).await?;
                    }
                }
                self.show(&net, false, out).await
            }
            Ask::Invite { net, uses, secs } => {
                self.invite(&self.net(net.as_deref())?, uses, secs, out).await
            }
            Ask::Let { name, net, yes } => self.net(net.as_deref())?.answer(&name, yes),
            Ask::Remove { who, ban } => {
                let (net, who) = self.node.resolve(&who)?;
                net.remove(&who, ban)
            }
            Ask::Leave { net } => {
                self.net(Some(&net))?.leave();
                Ok(())
            }
            Ask::Rename { net, to } => self.net(Some(&net))?.rename(&to),
            Ask::Direct { net, yes, show_ip } => {
                self.may_show(show_ip)?;
                let net = self.net(net.as_deref())?;
                net.allow_direct(yes);
                self.show_ip(&net, show_ip, out).await
            }
            Ask::List { who: Some(who), .. } => {
                let (net, who) = self.node.resolve(&who)?;
                let them = member(&net, &who)?;
                for s in net.services(&who).await? {
                    let name = if s.name.is_empty() { "(no name)" } else { &s.name };
                    let udp = if s.udp { " (UDP)" } else { "" };
                    out.say(format!("{}:{}{udp}  {name}", them.host, s.port)).await?;
                }
                Ok(())
            }
            Ask::List { who: None, long } => {
                out.note(self.node.status()).await?;
                if let Some(reach) = self.node.reach() {
                    out.note(reach.to_string()).await?;
                }
                for net in self.node.networks() {
                    self.show(&net, long, out).await?;
                }
                Ok(())
            }
            Ask::Verify { who, matches } => {
                let (net, who) = self.node.resolve(&who)?;
                if let Some(yes) = matches {
                    return net.set_verified(&who, yes);
                }
                let host = member(&net, &who)?.host;
                out.say(net.safety_number(&who)?).await?;
                out.note(format!(
                    "Compare this with what they see, in person or on a call, not over cxn. If \
                     it's the same: cxn verify {host} --matches"
                ))
                .await
            }
            Ask::Expose(e) => self.expose(e, out).await,
            Ask::Unexpose { port, net, udp } => {
                let net = self.net(net.as_deref())?;
                let mut shown = hold(&self.shown);
                let before = shown.len();
                shown.retain(|s| s.net != net || (s.port, s.udp) != (port, udp));
                if shown.len() == before {
                    let udp = if udp { "UDP " } else { "" };
                    bail!("{udp}port {port} isn't shared in {}", net.label());
                }
                Ok(())
            }
            Ask::Map { target, local, udp } => {
                self.map(&target, local, udp.map(Life::get), out).await
            }
            Ask::Open { target } => {
                let (host, port) = split_port(&target).unwrap_or((&target, 80));
                let (net, _) = self.node.resolve(host)?;
                let web = self.node.web(host, port).await?;
                out.put(Answer::Browse { proxy: web.addr(), page: web.start_page(), site: target })
                    .await?;
                // Until the browser is closed, or there's nothing left to see.
                let why = net.ended().await;
                bail!("the network ended: {}", clean(&why))
            }
            Ask::Who { port, udp } => {
                let key = if udp { self.node.caller_udp(port) } else { self.node.caller(port) };
                let key = key.context("no connection from that port")?;
                let hosts: Vec<_> = self
                    .node
                    .networks()
                    .iter()
                    .filter_map(|n| member(n, &key).ok())
                    .map(|m| m.host)
                    .collect();
                out.say(hosts.join(" ")).await
            }
            Ask::Env => {
                let mut socks = self.socks.lock().await;
                if socks.is_none() {
                    let s = match self.node.socks(SOCKS_PORT).await {
                        Ok(s) => s,
                        Err(_) => self.node.socks(0).await?,
                    };
                    *socks = Some(s);
                }
                let url = socks.as_ref().map(|s| s.url()).unwrap_or_default();
                let set = if cfg!(windows) { "set " } else { "export " };
                out.say(format!("{set}ALL_PROXY={url}")).await?;
                out.note(
                    "Programs with this setting reach cxn names and nothing else. Don't use it \
                     for a browser: sites could read each other's cookies and reach this machine.",
                )
                .await
            }
            Ask::Watch => {
                let mut news = self.news.subscribe();
                loop {
                    match news.recv().await {
                        Ok(line) => out.say(line).await?,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            out.note(format!("({n} lines missed)")).await?
                        }
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    }
                }
            }
            Ask::Stop => {
                self.stop.notify_one();
                Ok(())
            }
        }
    }

    /// Tor takes a while the first time.
    async fn ready(&self, out: &mut Out) -> Result<()> {
        let mut last = String::new();
        loop {
            let status = self.node.status();
            if !status.starts_with("tor") || status == "tor ready" {
                return Ok(());
            }
            if status.starts_with("tor failed") {
                bail!(status);
            }
            if status != last {
                out.note(status.clone()).await?;
                last = status;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    async fn open_port(&self, out: &mut Out) -> Result<()> {
        if self.node.reach().is_none() {
            out.note("asking your router...").await?;
        }
        out.note(self.node.open_port().await?.to_string()).await
    }

    async fn invite(
        &self,
        net: &Net,
        uses: Option<u32>,
        secs: Option<u64>,
        out: &mut Out,
    ) -> Result<()> {
        let code = net.invite(secs.map(Duration::from_secs), uses)?;
        let who = match uses.unwrap_or(1) {
            1 => "one person".into(),
            n => format!("{n} people"),
        };
        let mins = secs.unwrap_or(600).div_ceil(60);
        out.note(format!("For {who}, within {mins} minutes. Send it privately:")).await?;
        out.say(code).await
    }

    /// Before anything is made or joined that would then lack it.
    fn may_show(&self, wanted: bool) -> Result<()> {
        if wanted && !self.node.over_tor() {
            bail!("--show-ip is for nodes started with --tor; here --direct is all it takes");
        }
        Ok(())
    }

    async fn show_ip(&self, net: &Net, yes: bool, out: &mut Out) -> Result<()> {
        if !self.node.over_tor() || net.ip_shown() == yes {
            return Ok(());
        }
        if !net.show_ip(yes)? {
            let why = "This machine has no public IPv6 address right now, so --show-ip can't do \
                       anything yet. Everything goes over Tor. If IPv4 is all there is, start \
                       the node with --stun.";
            out.note(why).await?;
        }
        Ok(())
    }

    async fn show(&self, net: &Net, long: bool, out: &mut Out) -> Result<()> {
        out.say(net.label()).await?;
        for m in net.members() {
            let mut about = Vec::new();
            if m.is_me {
                about.push("you".into());
            }
            if m.is_host {
                about.push("host".into());
            }
            if !m.is_me {
                about.push(match (m.verified, m.confirmed_by.is_empty(), m.is_host) {
                    (true, ..) => "verified".into(),
                    (_, false, _) => format!("confirmed by {}", list(m.confirmed_by.clone())),
                    // The invite came with the host's key.
                    (_, _, true) => "from the invite".into(),
                    // Nobody stands between the host and a member.
                    _ if net.is_host() => "connected to you".into(),
                    _ => "unconfirmed: only the host says so".into(),
                });
            }
            if m.shown {
                about.push("direct link outside Tor".into());
            } else if m.direct && !m.is_host && !net.is_host() {
                about.push("direct link".into());
            }
            let host = if m.host == m.address { clean(&m.name) } else { m.host.clone() };
            out.say(format!("  {host}  ({})", about.join(", "))).await?;
            if long || m.host == m.address {
                out.say(format!("    {}", m.address)).await?;
            }
        }
        let shared: Vec<String> = hold(&self.shown)
            .iter()
            .filter(|s| s.net == *net)
            .map(|s| format!("  sharing {} {}: {}", s.port, s.name, s.what))
            .collect();
        for s in shared {
            out.say(s).await?;
        }
        Ok(())
    }

    async fn expose(&self, e: Expose, out: &mut Out) -> Result<()> {
        let net = self.net(e.net.as_deref())?;
        let port = e.remote.unwrap_or(e.port);
        let name = clean(&e.name.unwrap_or_default());
        let target = match &e.elsewhere {
            None => Target::Port(e.port),
            Some(ip) => {
                let ip: IpAddr = ip.parse().context("--elsewhere needs an IP address")?;
                Target::Elsewhere(SocketAddr::new(ip, e.port))
            }
        };
        let place = match target {
            Target::Port(p) => format!("127.0.0.1:{p}"),
            Target::Elsewhere(a) => a.to_string(),
        };
        let (allow, whom) = if e.to.is_empty() {
            (Allow::Everyone, format!("everyone in {}, now and later", net.label()))
        } else {
            // Names now, keys from here on.
            let keys = e.to.iter().map(|n| net.find(n)).collect::<Result<HashSet<_>>>()?;
            (Allow::Only(keys), format!("{} only", list(e.to)))
        };
        let udp = e.udp.is_some();
        let exposed = match e.udp {
            Some(life) => net.expose_udp(port, &name, target, allow, life.get())?,
            None => net.expose(port, &name, target, allow)?,
        };
        let place = if udp { format!("UDP {place}") } else { place };
        let what = format!("{place}, for {whom}");
        let title = if name.is_empty() { "It".to_string() } else { name.clone() };
        hold(&self.shown).push(Shown {
            net: net.clone(),
            port,
            udp,
            name,
            what,
            _exposed: exposed,
        });
        let me = net.members().into_iter().find(|m| m.is_me).map(|m| m.host).unwrap_or_default();
        out.say(format!("{title} ({place}) is open to {whom}: {me}:{port}")).await?;
        // With UDP there's no telling.
        if !udp && !target.is_up().await {
            out.note(format!(
                "Nothing answers at {place} yet. Start your program there; no need to expose it \
                 again."
            ))
            .await?;
        }
        let sensitive = if udp { SENSITIVE_UDP } else { SENSITIVE };
        if let Some((_, what)) = sensitive.iter().find(|(p, _)| *p == e.port) {
            let flag = if udp { " --udp" } else { "" };
            out.note(format!(
                "Careful: that's usually {what}. `cxn unexpose {port}{flag}` closes it again."
            ))
            .await?;
        }
        if e.elsewhere.is_some() {
            out.note(format!("Careful: this lets them into your own network, at {place}.")).await?;
        }
        Ok(())
    }

    async fn map(
        &self,
        target: &str,
        local: Option<u16>,
        udp: Option<cxn::Life>,
        out: &mut Out,
    ) -> Result<()> {
        let (host, port) = split_port(target)?;
        let (net, who) = self.node.resolve(host)?;
        let lead = async |local| match udp {
            Some(life) => net.forward_udp(&who, port, local, life).await,
            None => net.forward(&who, port, local).await,
        };
        let forward = match (lead(local.unwrap_or(port)).await, local) {
            (Ok(f), _) => f,
            (Err(e), Some(_)) => return Err(e),
            // It was only a wish.
            (Err(_), None) => lead(0).await?,
        };
        let them = member(&net, &who)?.host;
        let kind = if udp.is_some() { " (UDP)" } else { "" };
        out.say(format!("{} leads to {them}:{port}{kind}", forward.addr())).await?;
        // A program that speaks UDP gets no answer rather than an error, so
        // say it here.
        if udp.is_some() {
            let list = net.services(&who).await;
            if list.is_ok_and(|l| !l.iter().any(|s| s.udp && s.port == port)) {
                out.note(format!(
                    "{them} doesn't share UDP port {port} with you, so far. Once they do, it \
                     works: cxn expose {port} --udp"
                ))
                .await?;
            }
        }
        // The client goes, or the network does. Either way the port goes too.
        let why = net.ended().await;
        bail!("the network ended: {}", clean(&why))
    }
}

fn member(net: &Net, key: &[u8; 32]) -> Result<Member> {
    net.members().into_iter().find(|m| m.key == *key).context("they've left")
}
