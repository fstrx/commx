//! What most programs need: join a network, open streams, take streams.

use anyhow::{anyhow, bail, Context, Result};
use commx_core::identity::Identity;
use commx_core::invite::Invite;
use commx_core::room::{KillMode, RoomConfig, DEFAULT_GRACE_SECS};
use commx_core::safety::safety_number;
use commx_core::text::{clean, valid_alias};
use commx_core::wire::WireMsg;
use commx_core::RoomId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{broadcast, watch};

use crate::app::{lock, pump, App, Event, PeerKind, Shared};
use crate::local::{self, Callers, Proto, Running, Socks, Target, Web};
use crate::log::warn;
use crate::names::{self, Host};
use crate::network::Network;
use crate::node::{self, Tasks};
use crate::router::{public_v6, Reach};
use crate::transport::tor::TorOpts;
use crate::transport::{Endpoint, Transport};
use crate::tunnel::{self, Allow, Datagram, Gone, Life, Listener, Stream};

/// Events a slow receiver may lag behind before it misses some.
const EVENTS: usize = 256;
/// Most services one member may tell another about.
const MAX_SERVICES: usize = 64;
/// Seconds. A new circuit to an onion service that has just moved takes a while.
const GRACE_TOR: u64 = 120;
/// For last words to get out.
const GOODBYE: Duration = Duration::from_millis(300);
/// To ask for them, and to tell.
const ASK_TIMEOUT: Duration = Duration::from_secs(10);

/// Something happened in a network.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Happening {
    Joined {
        name: String,
    },
    Left {
        name: String,
    },
    /// A member's link broke, and they may still come back.
    Away {
        name: String,
    },
    Back {
        name: String,
    },
    /// Our own link to the host broke, and we're trying to get back.
    Lost,
    Reconnected,
    /// This member was told something else about who is in the network: the
    /// host may be lying. Tell your user.
    ListsDiffer {
        name: String,
    },
    /// Someone waits to be let in; see [`Net::answer`].
    Knock {
        name: String,
        fingerprint: String,
    },
    Ended {
        reason: String,
    },
}

struct Entry {
    label: String,
    events: broadcast::Sender<Happening>,
    ended: watch::Sender<Option<String>>,
    /// Members whose safety number the user compared.
    verified: HashSet<[u8; 32]>,
    /// Answers "what do you offer me?" on port 0.
    _catalog: Running,
}

/// The [`App`] behind [`Node`]: networks with nothing in their log.
struct Plain {
    node: node::Node,
    nets: HashMap<RoomId, Entry>,
}

impl App for Plain {
    type Work = ();

    fn node(&mut self) -> &mut node::Node {
        &mut self.node
    }

    fn on_event(&mut self, id: RoomId, event: Event) {
        let what = match event {
            Event::Submitted(s) => {
                if let Some(net) = self.node.network_mut(&id) {
                    net.refuse(s, "this network has no messages");
                }
                return;
            }
            Event::Ended { reason, .. } => {
                if let Some(e) = self.nets.remove(&id) {
                    let _ = e.events.send(Happening::Ended { reason: reason.clone() });
                    e.ended.send_replace(Some(reason));
                }
                return;
            }
            Event::Joined(m) => Happening::Joined { name: m.name },
            Event::Left { name, .. } => Happening::Left { name },
            Event::Away { name, .. } => Happening::Away { name },
            Event::Back { name, .. } => Happening::Back { name },
            Event::Lost => Happening::Lost,
            Event::Reconnected => Happening::Reconnected,
            Event::ListsDiffer { name, .. } => Happening::ListsDiffer { name },
            Event::Knock { name, fingerprint } => Happening::Knock { name, fingerprint },
            _ => return,
        };
        if let Some(e) = self.nets.get(&id) {
            let _ = e.events.send(what);
        }
    }

    fn on_message(&mut self, _: RoomId, _: PeerKind, _: WireMsg) -> Option<()> {
        None
    }

    async fn work(_: &Shared<Self>, _: RoomId, _: PeerKind, (): ()) {}
}

/// How to run a [`Node`]. Get one from [`Node::builder`].
#[derive(Default)]
pub struct Builder {
    listen: Option<String>,
    advertise: Option<String>,
    tor: Option<(TorOpts, PathBuf)>,
    any_local_user: bool,
    no_udp: bool,
    open_port: bool,
    stun: Option<String>,
}

impl Builder {
    /// Take in members of networks we host here. By default on any free port
    /// of every address.
    pub fn listen(mut self, addr: impl Into<String>) -> Self {
        self.listen = Some(addr.into());
        self
    }

    /// The address to put in invites, if others reach us at another one.
    pub fn advertise(mut self, addr: impl Into<String>) -> Self {
        self.advertise = Some(addr.into());
        self
    }

    /// Do everything over Tor. It runs a `tor` of its own, which keeps its
    /// files in `dir`.
    pub fn tor(mut self, opts: TorOpts, dir: impl Into<PathBuf>) -> Self {
        self.tor = Some((opts, dir.into()));
        self
    }

    /// Let every user of this machine use [`Net::forward`] and
    /// [`Node::socks`], not just the one we run as.
    pub fn any_local_user(mut self) -> Self {
        self.any_local_user = true;
        self
    }

    /// Send datagrams over TCP too, where a lost packet holds up the rest.
    /// Without this they take UDP whenever it gets through, on the same port
    /// as TCP. Over Tor there's never any UDP, but for what [`Net::show_ip`]
    /// allows. Direct links don't use it either then, which leaves fewer ways
    /// to get one.
    pub fn no_udp(mut self) -> Self {
        self.no_udp = true;
        self
    }

    /// Direct links through routers need to know our IPv4 address outside, and
    /// the port. Ask this STUN server (`host` or `host:port`), each time
    /// before we try, if [`Net::allow_direct`] and [`Net::show_ip`] let us.
    ///
    /// Whoever runs it learns our IP address and when we try, but nothing else.
    /// That also goes for the lookup of its name, and with Tor, neither of the
    /// two goes over it. So there's none unless you pick one.
    pub fn stun(mut self, server: impl Into<String>) -> Self {
        self.stun = Some(server.into());
        self
    }

    /// See [`Node::open_port`], which this calls right after the start.
    pub fn open_port(mut self) -> Self {
        self.open_port = true;
        self
    }

    pub async fn start(self) -> Result<Node> {
        let fit = |t: Transport| {
            let t = if self.no_udp { t.no_udp() } else { t };
            match self.stun {
                Some(server) => t.stun(server),
                None => Ok(t),
            }
        };
        let (transport, tcp, tor) = match self.tor {
            Some((opts, dir)) => {
                let t = Arc::new(fit(Transport::tor())?);
                let task = t.start_tor(opts, dir);
                (t, None, Some(Running(task)))
            }
            None => {
                // On Windows a socket for `[::]` takes no IPv4.
                let any = if cfg!(windows) { "0.0.0.0:0" } else { "[::]:0" };
                let tcp = bind(self.listen.as_deref().unwrap_or(any)).await?;
                let (addr, also) = match self.advertise {
                    Some(a) => (a, None),
                    None => (reachable_at(&tcp)?, reachable_by_v6(&tcp)),
                };
                let t = Transport::tcp(addr)
                    .listening_at(tcp.local_addr()?)
                    .also_at(also.into_iter().collect());
                (Arc::new(fit(t)?), Some(tcp), None)
            }
        };
        let mut node = node::Node::new(transport.clone());
        node.allow_tunnels();
        let shared = Arc::new(Mutex::new(Plain { node, nets: HashMap::new() }));
        let at = tcp.as_ref().map(|t| t.local_addr()).transpose()?;
        let udp = match &tcp {
            Some(tcp) if !self.no_udp => {
                let at = tcp.local_addr()?;
                let udp = UdpSocket::bind(at).await;
                udp.map_err(|e| warn(&format!("no UDP on {at}, so datagrams use TCP: {e}"))).ok()
            }
            _ => None,
        };
        let tasks = node::start(&shared, tcp, udp);
        let node = Node(Arc::new(Inner {
            shared,
            transport,
            at,
            callers: Arc::default(),
            anyone: self.any_local_user,
            tasks,
            _tor: tor,
        }));
        if self.open_port {
            node.open_port().await?;
        }
        Ok(node)
    }
}

/// Listen for peers. A machine without IPv6 can't do `[::]`; use IPv4 then.
pub async fn bind(listen: &str) -> Result<TcpListener> {
    let res = match (TcpListener::bind(listen).await, listen.strip_prefix("[::]:")) {
        (Err(_), Some(port)) => TcpListener::bind(format!("0.0.0.0:{port}")).await,
        (res, _) => res,
    };
    res.with_context(|| format!("listen on {listen}"))
}

/// Best guess at our LAN address, or the IPv6 one if there's no other and we
/// listen there. A UDP "connect" picks a route without sending anything.
fn guess_ip(v6: bool) -> IpAddr {
    let route = |from: &str, to: &str| {
        let s = std::net::UdpSocket::bind(from).ok()?;
        s.connect(to).ok()?;
        s.local_addr().ok().map(|a| a.ip())
    };
    route("0.0.0.0:0", "192.0.2.1:9")
        .or_else(|| route("[::]:0", "[2001:db8::1]:9").filter(|_| v6))
        .unwrap_or(IpAddr::from([127, 0, 0, 1]))
}

/// What to put in invites for this listener, as far as we can tell.
pub fn reachable_at(tcp: &TcpListener) -> Result<String> {
    let at = tcp.local_addr()?;
    let ip = if at.ip().is_unspecified() { guess_ip(at.is_ipv6()) } else { at.ip() };
    Ok(SocketAddr::new(ip, at.port()).to_string())
}

/// Our IPv6 address, if we have a public one and listen there. No sign of a
/// router in between that would have to know about us, so it's a good one for
/// direct links.
fn reachable_by_v6(tcp: &TcpListener) -> Option<SocketAddr> {
    let at = tcp.local_addr().ok()?;
    if !at.ip().is_unspecified() || !at.is_ipv6() {
        return None;
    }
    public_v6().map(|ip| SocketAddr::new(ip.into(), at.port()))
}

/// What a new network is like.
#[derive(Clone, Debug)]
pub struct Options {
    name: String,
    /// It ends for everyone when any member drops, not only the host.
    pub any_member_ends_it: bool,
    /// Someone silent for this long is gone. `None`: 15 seconds, or two minutes
    /// over Tor, which takes longer to connect again.
    pub grace: Option<Duration>,
    /// Members whose connection breaks may come back within that time.
    pub may_return: bool,
    /// It ends this long after it was made.
    pub max_age: Option<Duration>,
    /// Ask before letting anyone in, invite or not; see [`Happening::Knock`].
    pub approve: bool,
}

impl Options {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            any_member_ends_it: false,
            grace: None,
            may_return: true,
            max_age: None,
            approve: false,
        }
    }
}

struct Inner {
    shared: Shared<Plain>,
    transport: Arc<Transport>,
    /// What we listen on. Not over Tor.
    at: Option<SocketAddr>,
    callers: Arc<Callers>,
    anyone: bool,
    tasks: Tasks,
    _tor: Option<Running>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let mut app = lock(&self.shared);
        app.node.end_all("the program stopped");
        pump(&mut *app);
        drop(app);
        self.tasks.stop();
    }
}

/// This process's place in any number of networks. Clones are the same node;
/// when the last of them and of its [`Net`]s is gone, its networks end.
#[derive(Clone)]
pub struct Node(Arc<Inner>);

impl Node {
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Where others reach us, or how far Tor is.
    pub fn status(&self) -> String {
        self.0.transport.label()
    }

    /// Does everything here go over Tor, except for what [`Net::show_ip`]
    /// allows?
    pub fn over_tor(&self) -> bool {
        self.0.transport.is_tor()
    }

    /// Ask the router to let people from the internet in, for the networks we
    /// host, and keep it that way until this node is closed. Invites made
    /// from then on have the address, so whoever sees one learns it.
    ///
    /// Returns what came of it; calling it again returns the latest. It goes
    /// on trying, so it may work later. An error means that there's nothing to
    /// open, since everything goes over Tor.
    pub async fn open_port(&self) -> Result<Reach> {
        let at = self.0.at.context("over Tor no port has to be open")?;
        let udp = lock(&self.0.shared).node.has_udp();
        self.0.transport.open_port(at, udp).await
    }

    /// What came of [`Self::open_port`], if it was called.
    pub fn reach(&self) -> Option<Reach> {
        self.0.transport.reach()
    }

    /// Host a new network as `me`. Use a new identity for each network, unless
    /// people should be able to tell it's you in several.
    pub async fn create(&self, me: Identity, opts: Options) -> Result<Net> {
        if !valid_alias(&me.name) {
            bail!("a name is 1-32 letters, digits and _ - . +");
        }
        let mode = if opts.any_member_ends_it { KillMode::AnyMember } else { KillMode::HostOnly };
        let usual = if self.over_tor() { GRACE_TOR } else { DEFAULT_GRACE_SECS };
        let grace = opts.grace.unwrap_or(Duration::from_secs(usual));
        let mut cfg = RoomConfig::new(&opts.name, mode, grace.as_secs());
        cfg.resume = opts.may_return;
        cfg.max_age_secs = opts.max_age.map(|d| d.as_secs());
        let Endpoint { addr, onion } = self.0.transport.room_endpoint(true).await?;
        let mut app = lock(&self.0.shared);
        let made = app.node.create(Arc::new(me), cfg, opts.approve, addr);
        let id = match made {
            Ok(id) => id,
            Err(e) => {
                if let Some(onion) = onion {
                    self.0.transport.release(onion.id);
                }
                return Err(e);
            }
        };
        if let Some(onion) = onion {
            node::serve_onion(&self.0.shared, &mut app.node, &id, onion);
        }
        self.enter(&mut app, id)
    }

    /// Join a network with an invite.
    pub async fn join(&self, me: Identity, invite: &str) -> Result<Net> {
        self.join_with(me, invite, None, || ()).await
    }

    /// Join with an invite that needs a password, or a network where a person
    /// lets you in: `on_wait` is called once that's what we're waiting for.
    pub async fn join_with(
        &self,
        me: Identity,
        invite: &str,
        password: Option<&str>,
        on_wait: impl Fn(),
    ) -> Result<Net> {
        let invite = Invite::decode(invite)?;
        let id = crate::join::join(&self.0.shared, Arc::new(me), invite, password, on_wait).await?;
        self.enter(&mut lock(&self.0.shared), id)
    }

    /// Give a network its local name, and what every network has.
    fn enter(&self, app: &mut Plain, id: RoomId) -> Result<Net> {
        // It may be over already, if its host was quick.
        let net = app.node.network(&id).ok_or_else(|| anyhow!("the network has just ended"))?;
        let wanted = names::nearest_label(&net.config().name).unwrap_or_else(|| "net".into());
        let taken = |l: &str| names::reserved(l) || app.nets.values().any(|e| e.label == l);
        let label = std::iter::once(wanted.clone())
            .chain((2..).map(|n| format!("{wanted}-{n}")))
            .find(|l| !taken(l))
            .unwrap_or(wanted);
        let l = app.node.listen(&id, 0, "", Allow::Everyone).context("port 0 is taken")?;
        let ports = app.node.ports(&id).context("the network has just ended")?;
        let catalog = Running(tokio::spawn(tell_services(l, ports)).abort_handle());
        let (ended, _) = watch::channel(None);
        let (events, _) = broadcast::channel(EVENTS);
        app.nets.insert(
            id,
            Entry { label, events, ended, verified: HashSet::new(), _catalog: catalog },
        );
        self.net(app, id).context("the network has just ended")
    }

    fn net(&self, app: &Plain, id: RoomId) -> Option<Net> {
        let ended = app.nets.get(&id)?.ended.subscribe();
        Some(Net { node: self.clone(), id, ended })
    }

    /// End every network, and give the others time to hear it from us instead
    /// of having to notice. Dropping the node ends them too, but a process
    /// that exits right after may not get to say so.
    pub async fn close(self) {
        {
            let mut app = lock(&self.0.shared);
            app.node.end_all("the program stopped");
            pump(&mut *app);
        }
        tokio::join!(tokio::time::sleep(GOODBYE), self.0.transport.close());
    }

    /// Every network we're in, by its local name.
    pub fn networks(&self) -> Vec<Net> {
        let app = lock(&self.0.shared);
        let mut all: Vec<_> = app.nets.iter().map(|(id, e)| (e.label.clone(), *id)).collect();
        all.sort();
        all.into_iter().filter_map(|(_, id)| self.net(&app, id)).collect()
    }

    /// A network by its local name.
    pub fn network(&self, label: &str) -> Option<Net> {
        let app = lock(&self.0.shared);
        let id = *app.nets.iter().find(|(_, e)| e.label.eq_ignore_ascii_case(label))?.0;
        self.net(&app, id)
    }

    /// Who `bob.lounge`, `bob.lounge.cxn` or a key address is.
    pub fn resolve(&self, host: &str) -> Result<(Net, [u8; 32])> {
        self.find(
            names::parse(host, false)
                .with_context(|| format!("'{}' isn't a name like bob.lounge", clean(host)))?,
        )
    }

    pub(crate) fn resolve_strict(&self, host: &str) -> Result<(Net, [u8; 32])> {
        self.find(names::parse(host, true).context("not a cxn name")?)
    }

    fn find(&self, host: Host) -> Result<(Net, [u8; 32])> {
        match host {
            Host::Member { alias, network } => {
                let net = self
                    .network(&network)
                    .with_context(|| format!("you're not in a network called '{network}'"))?;
                let who = net.find(&alias)?;
                Ok((net, who))
            }
            Host::Key(label) => {
                let is_it = |m: &Member| m.address.split('.').next() == Some(&label);
                self.networks()
                    .into_iter()
                    .find_map(|n| {
                        let key = n.members().into_iter().find(is_it)?.key;
                        Some((n, key))
                    })
                    .context("nobody in your networks has that address")
            }
        }
    }

    /// Who is behind a connection to an exposed program, by the source port
    /// the program sees.
    pub fn caller(&self, source_port: u16) -> Option<[u8; 32]> {
        self.0.callers.get(Proto::Tcp, source_port)
    }

    /// The same for a program that's exposed with [`Net::expose_udp`].
    pub fn caller_udp(&self, source_port: u16) -> Option<[u8; 32]> {
        self.0.callers.get(Proto::Udp, source_port)
    }

    /// Start a proxy for one locked-down browser that shows the website at
    /// this port of `bob.lounge`, or whatever [`Self::resolve`] takes. All the
    /// browser can reach through it is what members share. It's up to you that
    /// the browser goes nowhere else (CXN.md §8.1).
    pub async fn web(&self, host: &str, port: u16) -> Result<Web> {
        let (net, who) = self.resolve(host)?;
        let them = net.members().into_iter().find(|m| m.key == who).context("they've left")?;
        Ok(Web::start(self.clone(), local::site(&them.host, port)).await?)
    }

    /// Start a SOCKS5 proxy on a loopback port (any free one for 0), for
    /// programs with a proxy setting. It only knows cxn names.
    pub async fn socks(&self, port: u16) -> std::io::Result<Socks> {
        Socks::start(self.clone(), port, self.0.anyone).await
    }
}

/// One of the people in a network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Unique in the network, but only the host's word unless `confirmed_by`
    /// or a safety number says otherwise.
    pub name: String,
    /// Signing key.
    pub key: [u8; 32],
    /// The address made from their keys, which can't be faked.
    pub address: String,
    /// What to type to reach them: `bob.lounge`, or the address if their name
    /// can't be part of one or somebody else's is the same but for case.
    pub host: String,
    pub is_host: bool,
    pub is_me: bool,
    /// Others who were told the same key for this name.
    pub confirmed_by: Vec<String>,
    /// You compared safety numbers; see [`Net::set_verified`].
    pub verified: bool,
    /// What we send each other doesn't go through the host right now; see
    /// [`Net::allow_direct`].
    pub direct: bool,
    /// The same outside Tor, though this node uses Tor; see [`Net::show_ip`].
    pub shown: bool,
}

/// A port another member lets us use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub port: u16,
    pub udp: bool,
    /// Chosen by them.
    pub name: String,
}

/// One network we're in. Clones are the same network.
#[derive(Clone)]
pub struct Net {
    node: Node,
    id: RoomId,
    ended: watch::Receiver<Option<String>>,
}

/// The same network, whatever it's called by now.
impl PartialEq for Net {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Net {
    fn with<T>(&self, f: impl FnOnce(&mut Plain) -> Result<T>) -> Result<T> {
        if let Some(why) = &*self.ended.borrow() {
            bail!("the network ended: {why}");
        }
        let mut app = lock(&self.node.0.shared);
        let res = f(&mut app);
        pump(&mut *app);
        res
    }

    fn view<T>(&self, f: impl FnOnce(&Network) -> T) -> Option<T> {
        lock(&self.node.0.shared).node.network(&self.id).map(f)
    }

    /// The node it's on.
    pub fn node(&self) -> &Node {
        &self.node
    }

    /// What it's called on this node.
    pub fn label(&self) -> String {
        let app = lock(&self.node.0.shared);
        app.nets.get(&self.id).map(|e| e.label.clone()).unwrap_or_default()
    }

    /// Call it something else on this node. Nobody else sees it.
    pub fn rename(&self, to: &str) -> Result<()> {
        // `--` stands between names where a dot can't (CXN.md §8.1).
        let to = names::label(to)
            .filter(|l| !l.contains("--"))
            .context("a network's name here is a-z, 0-9 and single - inside")?;
        if names::reserved(&to) {
            bail!("'{to}' is the ending of every name, so a network can't be called that");
        }
        self.with(|app| {
            if app.nets.iter().any(|(id, e)| *id != self.id && e.label == to) {
                bail!("you're already in a network called '{to}'");
            }
            if let Some(e) = app.nets.get_mut(&self.id) {
                e.label = to;
            }
            Ok(())
        })
    }

    /// A member's name, from their key.
    pub fn name_of(&self, who: &[u8; 32]) -> Option<String> {
        self.view(|n| n.name_of(who)).flatten()
    }

    pub fn is_host(&self) -> bool {
        self.view(|n| n.is_host()).unwrap_or(false)
    }

    /// Host: an invite, for one person and ten minutes unless you say
    /// otherwise.
    pub fn invite(&self, ttl: Option<Duration>, uses: Option<u32>) -> Result<String> {
        self.with(|app| app.node.make_invite(&self.id, ttl, uses))
    }

    /// Host: answer someone who waits to be let in.
    pub fn answer(&self, name: &str, let_in: bool) -> Result<()> {
        self.with(|app| app.node.answer(&self.id, name, let_in).map(drop))
    }

    /// Host: take someone out. With `ban`, their key can't come back.
    pub fn remove(&self, who: &[u8; 32], ban: bool) -> Result<()> {
        let name = self
            .members()
            .into_iter()
            .find(|m| m.key == *who)
            .map(|m| m.name)
            .context("they're not in the network")?;
        self.with(|app| app.node.kick(&self.id, &name, ban))
    }

    pub fn members(&self) -> Vec<Member> {
        let app = lock(&self.node.0.shared);
        let list = app.node.network(&self.id).map(|n| {
            let me = n.my_pk();
            let verified = app.nets.get(&self.id).map(|e| &e.verified);
            let label = app.nets.get(&self.id).map(|e| e.label.as_str()).unwrap_or_default();
            let host = |m: &commx_core::room::MemberInfo| {
                let same = |o: &&commx_core::room::MemberInfo| o.name.eq_ignore_ascii_case(&m.name);
                match names::label(&m.name) {
                    Some(l) if n.members().iter().filter(same).count() == 1 => {
                        format!("{l}.{label}")
                    }
                    _ => names::key_address(&m.id),
                }
            };
            let one = |m: &commx_core::room::MemberInfo| Member {
                host: host(m),
                name: m.name.clone(),
                key: m.id.sign_pk,
                address: names::key_address(&m.id),
                is_host: m.id == n.host().id,
                is_me: m.id.sign_pk == me,
                confirmed_by: n.confirmed_by(&m.id.sign_pk),
                verified: verified.is_some_and(|v| v.contains(&m.id.sign_pk)),
                direct: n.is_direct(&m.id.sign_pk),
                shown: n.is_shown(&m.id.sign_pk),
            };
            n.members().iter().map(one).collect::<Vec<_>>()
        });
        list.unwrap_or_default()
    }

    /// Connect directly to members who allow it too, so that not everything has
    /// to go through the host. It's faster, and the host no longer sees how
    /// much you say to each other, or when.
    ///
    /// Without Tor this is off at first, because those members then learn your
    /// IP address, and you learn theirs. Over Tor nobody learns anybody's, and
    /// it's on. Turning it off cuts the direct links there are, and what's
    /// open on them.
    pub fn allow_direct(&self, yes: bool) {
        lock(&self.node.0.shared).node.allow_direct(&self.id, yes);
    }

    /// Over Tor only: let members who allow the same learn your IP address, the
    /// host included, and learn theirs. Then streams and datagrams to them can
    /// go straight there, much faster, and even to a host whom nobody could
    /// reach without Tor: both ends connect to each other at the same moment.
    /// It takes a public IPv6 address on both sides, or [`Builder::stun`]; false
    /// if there's neither here right now. Joining, and everything else, stays on
    /// Tor.
    ///
    /// Without Tor it's an error, since [`Self::allow_direct`] is all it takes.
    pub fn show_ip(&self, yes: bool) -> Result<bool> {
        if !self.node.over_tor() {
            bail!("this node doesn't use Tor, so direct links are all it takes");
        }
        let mut app = lock(&self.node.0.shared);
        app.node.show_ip(&self.id, yes);
        Ok(app.node.transport.can_show_ip())
    }

    pub fn ip_shown(&self) -> bool {
        self.view(|n| n.ip_shown()).unwrap_or(false)
    }

    pub fn direct_allowed(&self) -> bool {
        self.view(|n| n.direct_allowed()).unwrap_or(false)
    }

    /// Compare this with what the member sees, in person or on a call. If it's
    /// the same, nobody sits between you.
    pub fn safety_number(&self, who: &[u8; 32]) -> Result<String> {
        self.view(|n| {
            let them = n.members().iter().find(|m| m.id.sign_pk == *who)?;
            Some(safety_number(&n.me().public(), &them.id))
        })
        .flatten()
        .context("they're not in the network")
    }

    /// Remember that the numbers matched (or didn't), until the network ends.
    pub fn set_verified(&self, who: &[u8; 32], yes: bool) -> Result<()> {
        self.with(|app| {
            let e = app.nets.get_mut(&self.id).context("the network has just ended")?;
            if yes {
                e.verified.insert(*who);
            } else {
                e.verified.remove(who);
            }
            Ok(())
        })
    }

    /// A member's key, by name. Fails if two names differ only in case.
    pub fn find(&self, name: &str) -> Result<[u8; 32]> {
        let all = self.members();
        let mut hits = all.iter().filter(|m| m.name.eq_ignore_ascii_case(name));
        match (hits.next(), hits.next()) {
            (Some(m), None) => Ok(m.key),
            (Some(_), Some(_)) => bail!("more than one member is called '{}'", clean(name)),
            _ => bail!("no member called '{}'", clean(name)),
        }
    }

    /// Open a stream to a port of another member.
    pub async fn connect(&self, name: &str, port: u16) -> Result<Stream> {
        Ok(self.connect_key(&self.find(name)?, port).await?)
    }

    /// The same, by key.
    pub async fn connect_key(&self, who: &[u8; 32], port: u16) -> Result<Stream, Gone> {
        tunnel::connect(&self.node.0.shared, &self.id, who, port).await
    }

    /// Take in streams on a port, from every member.
    pub fn listen(&self, port: u16) -> Result<Listener> {
        self.listen_for(port, "", Allow::Everyone)
    }

    /// Take in streams from some of them, and tell those what it's called.
    pub fn listen_for(&self, port: u16, name: &str, allow: Allow) -> Result<Listener> {
        if port == 0 {
            bail!("port 0 is taken");
        }
        self.with(|app| {
            app.node
                .listen(&self.id, port, name, allow)
                .with_context(|| format!("port {port} is taken"))
        })
    }

    /// Let members use a program that listens on this machine. It stops when
    /// the result is dropped.
    pub fn expose(&self, port: u16, name: &str, target: Target, allow: Allow) -> Result<Exposed> {
        let l = self.listen_for(port, name, allow)?;
        let place = l.place();
        let task = local::expose(l, target, self.node.0.callers.clone());
        Ok(Exposed { port, place, _task: task })
    }

    /// Send and take in datagrams on a port, for every member. With port 0
    /// it's any free one, which the others aren't told about.
    pub fn datagrams(&self, port: u16, life: Life) -> Result<Datagrams> {
        self.datagrams_for(port, "", Allow::Everyone, life)
    }

    /// The same, but take them in from some members only, and tell those what
    /// it's called.
    pub fn datagrams_for(
        &self,
        port: u16,
        name: &str,
        allow: Allow,
        life: Life,
    ) -> Result<Datagrams> {
        let inbox = self.with(|app| {
            app.node
                .take_dgrams(&self.id, port, name, allow)
                .with_context(|| format!("datagram port {port} is taken"))
        })?;
        Ok(Datagrams { net: self.clone(), inbox, life })
    }

    /// [`Self::expose`] for a program that listens on a UDP port. Every sender
    /// gets a socket of their own here, so it can tell them apart.
    pub fn expose_udp(
        &self,
        port: u16,
        name: &str,
        target: Target,
        allow: Allow,
        life: Life,
    ) -> Result<Exposed> {
        if port == 0 {
            bail!("port 0 is taken");
        }
        self.can_udp()?;
        let d = self.datagrams_for(port, name, allow, life)?;
        let place = d.inbox.place();
        let task = local::expose_udp(d, target, self.node.0.callers.clone());
        Ok(Exposed { port, place, _task: task })
    }

    /// Better to say so now than to lose everything without a word.
    fn can_udp(&self) -> Result<()> {
        let never =
            self.with(|app| Ok(app.node.network(&self.id).is_some_and(|n| n.never_dgrams())))?;
        if never {
            bail!("the host of {} has an older version, which can't carry UDP", self.label());
        }
        Ok(())
    }

    /// What a member lets us use.
    pub async fn services(&self, who: &[u8; 32]) -> Result<Vec<Service>, Gone> {
        let mut s = self.connect_key(who, 0).await?;
        let mut buf = Vec::new();
        let mut s = (&mut s).take(64 * 1024);
        match tokio::time::timeout(ASK_TIMEOUT, s.read_to_end(&mut buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Err(Gone::Closed),
            Err(_) => return Err(Gone::TimedOut),
        }
        let mut list: Vec<Service> = postcard::from_bytes(&buf).map_err(|_| Gone::Broken)?;
        list.truncate(MAX_SERVICES);
        // Their words on our screen.
        list.iter_mut().for_each(|s| s.name = clean(&s.name).chars().take(64).collect());
        Ok(list)
    }

    /// Make a port of theirs a port of this machine, for programs that know
    /// nothing of cxn: `127.0.0.1:local` (any free one for 0). Only programs
    /// of the same user get in.
    pub async fn forward(&self, who: &[u8; 32], port: u16, local: u16) -> Result<Forward> {
        let l = local::bind(local).await.with_context(|| format!("127.0.0.1:{local}"))?;
        let addr = l.local_addr()?;
        let (net, who, anyone) = (self.clone(), *who, self.node.0.anyone);
        let serve = local::serve(l, move |tcp| {
            let net = net.clone();
            async move {
                if !anyone && !local::is_ours(&tcp).await {
                    return;
                }
                match net.connect_key(&who, port).await {
                    Ok(stream) => local::join(tcp, stream).await,
                    Err(_) => {
                        let _ = tcp.set_zero_linger();
                    }
                }
            }
        });
        let ended = self.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = serve => {}
                _ = ended.ended() => {}
            }
        });
        Ok(Forward { addr, _task: Running(task.abort_handle()) })
    }

    /// [`Self::forward`] for UDP.
    pub async fn forward_udp(
        &self,
        who: &[u8; 32],
        port: u16,
        local: u16,
        life: Life,
    ) -> Result<Forward> {
        self.can_udp()?;
        let at = (Ipv4Addr::LOCALHOST, local);
        let sock = UdpSocket::bind(at).await.with_context(|| format!("127.0.0.1:{local}"))?;
        let addr = sock.local_addr()?;
        let serve = local::forward_udp(self.clone(), sock, (*who, port), life, self.node.0.anyone);
        let ended = self.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                _ = serve => {}
                _ = ended.ended() => {}
            }
        });
        Ok(Forward { addr, _task: Running(task.abort_handle()) })
    }

    /// What happens here from now on.
    pub fn events(&self) -> broadcast::Receiver<Happening> {
        let app = lock(&self.node.0.shared);
        match app.nets.get(&self.id) {
            Some(e) => e.events.subscribe(),
            // Over: a receiver that says so at once.
            None => broadcast::channel(1).1,
        }
    }

    /// Wait for the end, and hear the reason.
    pub async fn ended(&self) -> String {
        let mut rx = self.ended.clone();
        let why = rx.wait_for(|w| w.is_some()).await.ok().and_then(|w| w.clone());
        why.unwrap_or_else(|| "the program stopped".into())
    }

    /// Leave. If we host it, it ends for everyone.
    pub fn leave(&self) {
        let _ = self.with(|app| {
            app.node.end(&self.id, "you left", true);
            Ok(())
        });
    }
}

/// A port for datagrams, until this is dropped. They're for what is better lost
/// than late: each is sent once, and may arrive after a later one or not at
/// all. Everything else is as with streams: only the two ends can read them,
/// and who sent one is proven.
pub struct Datagrams {
    net: Net,
    inbox: tunnel::Inbox,
    life: Life,
}

impl Datagrams {
    /// The port others see them come from, and send to.
    pub fn port(&self) -> u16 {
        self.inbox.port()
    }

    pub fn life(&self) -> Life {
        self.life
    }

    /// Send one, of at most [`MAX_DATAGRAM`](crate::MAX_DATAGRAM) bytes. The
    /// first to a member waits until there's a tunnel to them, the others
    /// don't wait for anything. No error doesn't mean that it arrived.
    pub async fn send_to(&self, who: &[u8; 32], port: u16, bytes: &[u8]) -> Result<(), Gone> {
        let shared = &self.net.node.0.shared;
        let ports = (self.port(), port);
        tunnel::dgram::send(shared, &self.net.id, who, ports, self.life, bytes).await
    }

    /// The next one. If they come faster than they're taken, the oldest are
    /// lost. `None` when the network has ended.
    pub async fn recv(&self) -> Option<Datagram> {
        self.inbox.next().await
    }
}

/// A program others can use, until this is dropped.
pub struct Exposed {
    port: u16,
    place: tunnel::Place,
    _task: Running,
}

impl Drop for Exposed {
    fn drop(&mut self) {
        // At once: the task takes a moment to go, and the port may be wanted.
        self.place.free();
    }
}

impl Exposed {
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// A local port that leads to a member's, until this is dropped or the network
/// ends.
pub struct Forward {
    addr: SocketAddr,
    _task: Running,
}

impl Forward {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// Port 0: tell members what they may use here.
async fn tell_services(mut l: Listener, ports: Arc<tunnel::Ports>) {
    let mut open = tokio::task::JoinSet::new();
    while let Some(mut s) = l.accept().await {
        while open.try_join_next().is_some() {}
        if open.len() >= 32 {
            continue;
        }
        let list: Vec<Service> = ports
            .list(&s.peer())
            .into_iter()
            .take(MAX_SERVICES)
            .map(|(port, udp, name)| Service { port, udp, name })
            .collect();
        let Ok(bytes) = postcard::to_allocvec(&list) else { continue };
        open.spawn(async move {
            let _ = tokio::time::timeout(ASK_TIMEOUT, async {
                s.write_all(&bytes).await?;
                s.shutdown().await
            })
            .await;
        });
    }
}
