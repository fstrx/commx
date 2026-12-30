//! A node: every network this process is in, and what they share.

use anyhow::{bail, Result};
use commx_core::chain::Chain;
use commx_core::crypto::RoomKey;
use commx_core::identity::Identity;
use commx_core::room::{KillMode, MemberInfo, RoomConfig, MAX_GRACE_SECS, MIN_GRACE_SECS};
use commx_core::text::valid_name;
use commx_core::RoomId;
use rand::{rngs::OsRng, RngCore};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::admit::PendingInvite;
use crate::app::{lock, pump, App, Shared, Step};
use crate::door::Door;
use crate::join;
use crate::network::{Base, Network, Role};
use crate::sleep::SleepWatch;
use crate::supervise::supervise;
use crate::transport::{Onion, Transport};
use crate::tunnel::direct::Ticket;
use crate::udp::{self, Outbox, Via};

pub struct Node {
    pub(crate) transport: Arc<Transport>,
    pub(crate) nets: HashMap<RoomId, Network>,
    /// Bumped by every "end everything": a join still in flight is part of
    /// everything.
    pub(crate) wipes: u64,
    pub(crate) invites: HashMap<[u8; 16], PendingInvite>,
    /// UDP path id → which connection it belongs to.
    pub(crate) udp_index: HashMap<[u8; 8], (RoomId, Via)>,
    /// Set in direct-TCP mode once the UDP socket is up.
    pub(crate) udp_out: Option<Outbox>,
    pub(crate) udp_port: Option<u16>,
    /// The limit on strangers.
    pub(crate) door: Door,
    /// Networks whose host connection broke, for the reconnect task.
    pub(crate) lost_tx: mpsc::UnboundedSender<RoomId>,
    lost_rx: Option<mpsc::UnboundedReceiver<RoomId>>,
    pub(crate) sleep: SleepWatch,
    /// Last words of networks that are gone.
    pub(crate) steps: VecDeque<(RoomId, Step)>,
    pub(crate) pumping: bool,
    /// What we tell others that we can do (`Caps`); see
    /// [`Node::allow_tunnels`].
    pub(crate) features: u64,
    /// Members who know where we are, for a direct link.
    pub(crate) tickets: HashMap<[u8; 16], Ticket>,
    /// Test-only: panic in the next tick, outside any network.
    #[cfg(debug_assertions)]
    pub tick_fault: bool,
}

impl Node {
    pub fn new(transport: Arc<Transport>) -> Self {
        let (lost_tx, lost_rx) = mpsc::unbounded_channel();
        Self {
            transport,
            nets: HashMap::new(),
            wipes: 0,
            invites: HashMap::new(),
            udp_index: HashMap::new(),
            udp_out: None,
            udp_port: None,
            door: Door::default(),
            lost_tx,
            lost_rx: Some(lost_rx),
            sleep: SleepWatch::default(),
            steps: VecDeque::new(),
            pumping: false,
            features: 0,
            tickets: HashMap::new(),
            #[cfg(debug_assertions)]
            tick_fault: false,
        }
    }

    pub fn transport(&self) -> &Arc<Transport> {
        &self.transport
    }

    pub fn network(&self, id: &RoomId) -> Option<&Network> {
        self.nets.get(id)
    }

    pub fn network_mut(&mut self, id: &RoomId) -> Option<&mut Network> {
        self.nets.get_mut(id)
    }

    pub fn networks(&self) -> impl Iterator<Item = &Network> {
        self.nets.values()
    }

    /// Is the UDP fast path for voice and datagrams on?
    pub fn has_udp(&self) -> bool {
        self.udp_out.is_some()
    }

    pub(crate) fn next_step(&mut self) -> Option<(RoomId, Step)> {
        self.steps.pop_front().or_else(|| {
            self.nets.values_mut().find_map(|n| n.steps.pop_front().map(|step| (n.id, step)))
        })
    }

    /// Host a new network. `addr` comes from `Transport::room_endpoint`, and
    /// if that made an onion service, [`serve_onion`] is next. `approve`:
    /// joiners wait until [`Node::answer`] lets them in.
    pub fn create(
        &mut self,
        me: Arc<Identity>,
        mut cfg: RoomConfig,
        approve: bool,
        addr: String,
    ) -> Result<RoomId> {
        if !valid_name(&cfg.name, 48) {
            bail!("room name must be 1-48 printable chars");
        }
        if cfg.grace_secs > MAX_GRACE_SECS {
            bail!("grace can be at most {MAX_GRACE_SECS} seconds");
        }
        if cfg.ttl_secs == Some(0) || cfg.max_age_secs == Some(0) {
            bail!("timers must be at least a second");
        }
        cfg.grace_secs = cfg.grace_secs.max(MIN_GRACE_SECS);
        if cfg.is_dm {
            cfg.kill_mode = KillMode::AnyMember;
        }
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let host = MemberInfo { name: me.name.clone(), id: me.public() };
        let mut net = Network::new(Base {
            chain: Chain::genesis(id, host.id.sign_pk, &cfg),
            cfg,
            me,
            members: vec![host.clone()],
            host,
            key: RoomKey::generate(),
            epoch: 0,
            role: Role::Host { peers: HashMap::new() },
            addr,
            over_tor: self.transport.is_tor(),
        });
        net.approve = approve;
        self.nets.insert(id, net);
        Ok(id)
    }
}

/// Take in connections for a network that has its own onion service. The
/// listener lives exactly as long as the network.
pub fn serve_onion<A: App>(shared: &Shared<A>, node: &mut Node, id: &RoomId, onion: Onion) {
    let Some(net) = node.nets.get_mut(id) else {
        return node.transport.release(onion.id);
    };
    net.onion = Some(onion.id);
    net.onion_key = onion.client_key;
    let (alive, gone) = tokio::sync::oneshot::channel::<()>();
    net.listener = Some(alive);
    let accept = join::accept_loop(shared.clone(), Arc::new(onion.listener), Some(*id));
    tokio::spawn(async move {
        tokio::select! {
            _ = accept => {}
            _ = gone => {}
        }
    });
}

/// The loops of [`start`]. They go on until the process ends, or [`Self::stop`].
pub struct Tasks(Vec<AbortHandle>);

impl Tasks {
    pub fn stop(&self) {
        self.0.iter().for_each(|t| t.abort());
    }
}

/// Start the node's service loops: taking in peers on `tcp` (none in Tor
/// mode, where every network has its own listener), the UDP fast path for
/// voice, getting back to hosts we lost, and the kill switch.
///
/// They run supervised: if one dies it's restarted, and the node (with every
/// network on it) keeps going. See `supervise.rs`.
pub fn start<A: App>(
    shared: &Shared<A>,
    tcp: Option<TcpListener>,
    udp: Option<UdpSocket>,
) -> Tasks {
    let mut tasks = Vec::new();
    // Tor mode must never open UDP.
    let tor = lock(shared).node().transport.is_tor();
    if let (Some(sock), false) = (udp, tor) {
        let port = sock.local_addr().ok().map(|a| a.port());
        let (out, loops) = udp::start(shared.clone(), sock);
        tasks.extend(loops);
        let mut app = lock(shared);
        (app.node().udp_out, app.node().udp_port) = (Some(out), port);
    }
    if let Some(tcp) = tcp {
        let shared = shared.clone();
        let tcp = Arc::new(tcp);
        tasks.push(supervise("peer listener", move || {
            join::accept_loop(shared.clone(), tcp.clone(), None)
        }));
    }
    let lost = lock(shared).node().lost_rx.take();
    if let Some(mut lost) = lost {
        let shared = shared.clone();
        let task = tokio::spawn(async move {
            while let Some(id) = lost.recv().await {
                tokio::spawn(join::reconnect(shared.clone(), id));
            }
        });
        tasks.push(task.abort_handle());
    }
    let shared = shared.clone();
    tasks.push(supervise("kill-switch ticker", move || {
        let shared = shared.clone();
        async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                t.tick().await;
                let mut app = lock(&shared);
                app.node().tick();
                pump(&mut *app);
                app.on_tick();
                pump(&mut *app);
            }
        }
    }));
    Tasks(tasks)
}
