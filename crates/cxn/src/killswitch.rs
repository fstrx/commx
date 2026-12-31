//! Kill switch: liveness, what a drop means, and the end of a network.

use commx_core::room::KillMode;
use commx_core::text::clean;
use commx_core::wire::{nuke_bytes, verify_nuke, WireMsg};
use commx_core::RoomId;
use std::time::{Duration, Instant};

use crate::app::{Event, PeerKind, Step};
use crate::link::{Passed, Peer};
use crate::network::{mono_ms, Network, Role};
use crate::node::Node;
use crate::router::is_public;
use crate::supervise::{contain, Panicked};
use crate::tunnel::Gone;
use crate::udp::Via;

/// Longest reason a host may show us.
fn short(reason: &str) -> String {
    clean(reason).chars().take(100).collect()
}

impl Node {
    /// A message arrived on one of a network's connections. Returns what's
    /// not ours to finish.
    pub(crate) fn on_wire(&mut self, id: RoomId, from: PeerKind, msg: WireMsg) -> Option<Passed> {
        let tunnels = self.has_tunnels();
        let net = self.nets.get_mut(&id)?;
        #[cfg(debug_assertions)]
        if net.fault_armed == Some("wire") {
            panic!("injected fault: room wire handling");
        }
        // Once it moved elsewhere, links are leftovers: nothing they say
        // counts. The same goes for the last words of a link we lost; we're
        // already looking for a new one.
        if net.moved.is_some() || net.lost.is_some() {
            return None;
        }
        net.touch(from);
        match (from, msg) {
            (PeerKind::Member(pk), WireMsg::Submit(p)) => {
                // Test hook: a host that swallows valid submissions (OPEN-1).
                #[cfg(debug_assertions)]
                if net.fault_armed == Some("drop") {
                    return None;
                }
                net.submitted(pk, p);
            }
            (PeerKind::Member(_), WireMsg::Leave { .. }) => self.peer_gone(&id, from, "left"),
            (PeerKind::Host, WireMsg::Refused { author_sig, reason }) => {
                if let Some(kind) = net.pending.refused(&author_sig) {
                    net.tell(Event::Refused { kind, reason: short(&reason) });
                }
            }
            (PeerKind::Host, WireMsg::Removed { room_id, reason }) if room_id == id => {
                self.end(&id, &short(&reason), false);
            }
            (PeerKind::Host, WireMsg::Block(b)) => {
                if let Err(e) = net.member_block(b) {
                    self.broken(&id, &e);
                }
            }
            (PeerKind::Host, WireMsg::Nuke { room_id, sig })
                if room_id == id && verify_nuke(&net.chain.host_pk, &id, &sig) =>
            {
                self.end(&id, "host nuked the room", false);
            }
            (
                _,
                m @ (WireMsg::FileChunk { .. }
                | WireMsg::Voice { .. }
                | WireMsg::CallPresence { .. }
                | WireMsg::CallInfo { .. }
                | WireMsg::RadioGo { .. }),
            ) => return Some(Passed::Program(m)),
            (
                _,
                m @ (WireMsg::TunnelOpen { .. }
                | WireMsg::TunnelData { .. }
                | WireMsg::TunnelCredit { .. }
                | WireMsg::TunnelClose { .. }),
            ) if tunnels => return net.on_tunnel(from, m).map(Passed::Tunnel),
            (PeerKind::Host, WireMsg::SeenAt { ip }) if tunnels && is_public(ip.into()) => {
                net.tunnels.seen_at = Some(ip);
            }
            (_, WireMsg::TunnelDgram { room_id, tunnel, peer, life, data })
                if tunnels && room_id == id =>
            {
                net.on_dgram(from, (tunnel, peer), life, data);
            }
            _ => {}
        }
        None
    }

    /// Member: the host sent something no honest host sends.
    pub fn broken(&mut self, id: &RoomId, why: &anyhow::Error) {
        let reason = format!("integrity failure, host may be compromised: {why}");
        self.end(id, &reason, true);
    }

    /// One particular connection broke. In a network that allows coming back,
    /// the grace window (counted from when we last heard from them) decides;
    /// otherwise it's a drop.
    pub(crate) fn connection_lost(&mut self, id: RoomId, kind: PeerKind, conn: u64) {
        let Some(net) = self.nets.get_mut(&id) else { return };
        let waits = net.cfg.resume && net.moved.is_none();
        let current = match (&net.role, kind) {
            (Role::Host { peers }, PeerKind::Member(pk)) => peers.get(&pk),
            (Role::Member { host }, PeerKind::Host) => Some(host),
            _ => None,
        };
        // Already replaced by a newer connection: old news.
        let Some(last_seen) = current.filter(|p| p.conn == conn).map(|p| p.last_seen) else {
            return;
        };
        if !waits {
            return self.peer_gone(&id, kind, "connection lost");
        }
        match (&mut net.role, kind) {
            (Role::Host { peers }, PeerKind::Member(pk)) => {
                peers.remove(&pk);
                net.away.insert(pk, last_seen);
                let name = net.name_of(&pk).unwrap_or_else(|| "?".into());
                net.tell(Event::Away { pk, name });
            }
            (Role::Member { host }, _) => {
                *host = Peer::dead(last_seen);
                net.lost = Some(last_seen);
                net.tell(Event::Lost);
                let _ = self.lost_tx.send(id);
            }
            _ => {}
        }
        net.sweep_tunnels();
    }

    /// A member or the host is gone for good.
    pub(crate) fn peer_gone(&mut self, id: &RoomId, kind: PeerKind, why: &str) {
        let Some(net) = self.nets.get_mut(id) else { return };
        if net.moved.is_some() {
            // Liveness is somebody else's business now.
            if let (Role::Host { peers }, PeerKind::Member(pk)) = (&mut net.role, kind) {
                peers.remove(&pk);
            }
            return;
        }
        match kind {
            PeerKind::Host => self.end(id, &format!("host dropped ({why})"), false),
            PeerKind::Member(pk) => {
                let Role::Host { peers } = &mut net.role else { return };
                let (here, away) = (peers.remove(&pk), net.away.remove(&pk));
                if here.is_none() && away.is_none() {
                    return;
                }
                match net.cfg.kill_mode {
                    KillMode::AnyMember => {
                        let name = net.name_of(&pk).unwrap_or_else(|| "?".into());
                        net.tell(Event::Unlinked(pk));
                        net.steps.push_back(Step::End(format!("{name} dropped ({why})")));
                        net.sweep_tunnels();
                    }
                    // Members only receive blocks, never the key itself, so
                    // removing them + rotating locks them out going forward.
                    KillMode::HostOnly => self.remove_member(id, pk),
                }
            }
        }
    }

    /// End a network: tell the others if asked, drop every connection, wipe
    /// keys and chain from memory. The program wipes what it has on
    /// [`Event::Ended`].
    pub fn end(&mut self, id: &RoomId, reason: &str, tell: bool) {
        let Some(mut net) = self.nets.remove(id) else { return };
        net.tunnels.end(Gone::Network(reason.to_string()));
        // Whatever happens below, the program must hear of it.
        self.steps.push_back((
            *id,
            Step::Tell(Event::Ended {
                name: net.cfg.name.clone(),
                reason: reason.to_string(),
                told: tell,
            }),
        ));
        if tell {
            match &net.role {
                Role::Host { .. } => {
                    net.send_all(WireMsg::Nuke { room_id: *id, sig: net.me.sign(&nuke_bytes(id)) })
                }
                Role::Member { .. } => net.send_all(WireMsg::Leave { room_id: *id }),
            }
        }
        self.invites.retain(|_, i| &i.room_id != id);
        self.tickets.retain(|_, t| !t.is_for(id));
        if let Some(onion) = &net.onion {
            self.transport.release(onion.clone());
        }
        // Dropping it zeroizes its keys and closes its connections.
        drop(net);
    }

    pub fn end_all(&mut self, reason: &str) {
        self.wipes += 1;
        let ids: Vec<RoomId> = self.nets.keys().copied().collect();
        for id in ids {
            self.end(&id, reason, true);
        }
    }

    /// Runs every second: heartbeats, liveness, sleep detection, invite expiry.
    ///
    /// Each network is its own fault domain: if one network's step panics,
    /// that network ends and every other one still gets its heartbeats and
    /// its kill switch.
    pub(crate) fn tick(&mut self) {
        let now = Instant::now();
        #[cfg(debug_assertions)]
        if std::mem::take(&mut self.tick_fault) {
            panic!("injected fault: tick task");
        }

        let slept = self.sleep.tick();
        if !slept.is_zero() {
            let ids: Vec<RoomId> = self
                .nets
                .iter()
                .filter(|(_, n)| slept.as_secs() >= n.cfg.grace_secs)
                .map(|(id, _)| *id)
                .collect();
            for id in ids {
                let reason = format!("machine slept {}s, past the grace window", slept.as_secs());
                self.end(&id, &reason, true);
            }
        }

        let ids: Vec<RoomId> = self.nets.keys().copied().collect();
        for id in ids {
            let Some(net) = self.nets.get_mut(&id) else { continue };
            match contain(|| tick_one(net, now)) {
                Ok(due) => {
                    for d in due {
                        let done = contain(|| match d {
                            Due::Gone(kind, why) => self.peer_gone(&id, kind, why),
                            Due::Lost(kind, conn) => self.connection_lost(id, kind, conn),
                            Due::End(why) => self.end(&id, why, true),
                        });
                        if done.is_err() {
                            self.fault(&id);
                        }
                    }
                }
                Err(Panicked) => self.fault(&id),
            }
        }

        self.transport.set_silent(self.all_silent(now));
        self.invites.retain(|_, i| i.expires > now);
        // Forget UDP paths whose network or peer is gone.
        let nets = &self.nets;
        self.udp_index.retain(|_, (id, via)| {
            let Some(net) = nets.get(id) else { return false };
            match (&net.role, via) {
                (_, Via::Direct(who, tunnel)) => net.tunnels.ends.contains_key(&(*who, *tunnel)),
                (Role::Host { peers }, Via::Link(PeerKind::Member(pk))) => peers.contains_key(pk),
                (Role::Member { .. }, Via::Link(PeerKind::Host)) => true,
                _ => false,
            }
        });
    }

    /// Has everyone in every network been quiet for too long, though there is
    /// someone?
    fn all_silent(&self, now: Instant) -> bool {
        let nets = || self.nets.values().filter(|n| n.moved.is_none());
        let heard = nets().filter_map(|n| match &n.role {
            Role::Host { peers } => {
                peers.values().map(|p| p.last_seen).chain(n.away.values().copied()).max()
            }
            Role::Member { host } => Some(host.last_seen),
        });
        let (heard, silence) = (heard.max(), nets().map(|n| n.cfg.silence_secs()).min());
        heard.zip(silence).is_some_and(|(t, s)| now.duration_since(t).as_secs() >= s)
    }

    /// Code working on this network panicked: its state can't be trusted, so
    /// destroy it. Done with the panic already caught, so it never reaches
    /// the node.
    pub fn fault(&mut self, id: &RoomId) {
        // Even that is contained; worst case the network is just dropped.
        if contain(|| self.end(id, "internal fault (contained)", true)).is_err() {
            self.nets.remove(id);
        }
    }
}

/// What a network's tick found out.
enum Due {
    /// Past the grace window.
    Gone(PeerKind, &'static str),
    /// This connection is no good any more.
    Lost(PeerKind, u64),
    End(&'static str),
}

/// One network's per-second work.
fn tick_one(net: &mut Network, now: Instant) -> Vec<Due> {
    #[cfg(debug_assertions)]
    if net.fault_armed == Some("tick") {
        panic!("injected fault: room tick");
    }
    if let (true, Some(max)) = (net.is_host(), net.cfg.max_age_secs) {
        if now.duration_since(net.created).as_secs() >= max {
            return vec![Due::End("the room's time is up")];
        }
    }
    if net.moved.is_some() {
        // Heartbeats and liveness are done over there.
        return Vec::new();
    }
    net.sweep_tunnels();
    let grace = Duration::from_secs(net.cfg.grace_secs);
    if now.duration_since(net.last_hb) >= Duration::from_secs(net.cfg.heartbeat_secs()) {
        net.send_all(WireMsg::Heartbeat);
        net.last_hb = now;
    }
    if let Role::Member { host } = &mut net.role {
        if let Some(u) = &mut host.udp {
            u.maybe_ping();
        }
    }
    net.tunnels.ping_direct();
    let mut due = Vec::new();
    let resume = net.cfg.resume;
    let silence = Duration::from_secs(net.cfg.silence_secs());
    let mut look = |kind: PeerKind, p: &Peer| {
        let silent = now.duration_since(p.last_seen);
        if silent > grace {
            due.push(Due::Gone(kind, "timed out"));
        } else if resume && (p.overflowed() || silent > silence) {
            due.push(Due::Lost(kind, p.conn));
        } else if p.overflowed() {
            due.push(Due::Gone(kind, "can't keep up"));
        }
    };
    match &net.role {
        Role::Host { peers } => peers.iter().for_each(|(pk, p)| look(PeerKind::Member(*pk), p)),
        // Without a connection only the clock counts.
        Role::Member { .. } if net.lost.is_some_and(|t| now.duration_since(t) <= grace) => {}
        Role::Member { host } => look(PeerKind::Host, host),
    }
    for (pk, since) in &net.away {
        if now.duration_since(*since) > grace {
            due.push(Due::Gone(PeerKind::Member(*pk), "didn't come back"));
        }
    }
    if net.key_is_stale(now) && net.rotate_key().is_err() {
        due.push(Due::End("key rotation failed"));
    }
    for kind in net.pending.overdue(mono_ms(now)) {
        net.tell(Event::Overdue(kind));
    }
    due
}
