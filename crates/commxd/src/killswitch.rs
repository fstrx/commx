//! Kill switch: liveness, per-room nuke policy, and the nuke itself.

use commx_core::ipc::IpcEvent;
use commx_core::pending;
use commx_core::room::KillMode;
use commx_core::text::clean;
use commx_core::wire::{nuke_bytes, verify_nuke, WireMsg};
use commx_core::{room_id_hex, RoomId};
use std::time::{Duration, Instant};

use crate::files::FileState;
use crate::state::{
    mono_ms, Daemon, Events, Followup, Peer, PeerKind, Role, Room, KEY_MAX_AGE, KEY_MAX_MSGS,
};
use crate::supervise::contain;

const FILE_STALL: Duration = Duration::from_secs(90);

enum After {
    Nothing,
    Gone(&'static str),
    Nuke(String, bool),
    Radio {
        head: [u8; 32],
        grace: u64,
        hour: u32,
        pair_key: zeroize::Zeroizing<[u8; 32]>,
        sig: Vec<u8>,
    },
}

impl Daemon {
    /// A message arrived on one of a room's connections.
    pub fn on_wire(&mut self, room_id: RoomId, kind: PeerKind, msg: WireMsg) -> Followup {
        let ev = self.events.clone();
        let Some(room) = self.rooms.get_mut(&room_id) else { return Followup::default() };
        #[cfg(debug_assertions)]
        if room.fault_armed == Some("wire") {
            panic!("injected fault: room wire handling");
        }
        // On radio, IP connections are leftovers: nothing they say counts.
        if room.radio.is_some() {
            return Followup::default();
        }
        // The old connection's last words; we're already looking for a new one.
        if room.lost.is_some() {
            return Followup::default();
        }
        room.touch(kind);
        match msg {
            WireMsg::FileChunk { .. } => return room.on_chunk(&ev, kind, msg),
            WireMsg::Voice { .. } => {
                room.on_voice(&ev, kind, msg);
                return Followup::default();
            }
            WireMsg::CallPresence { call_id, member, joined, .. } => {
                room.on_presence(&ev, kind, call_id, member, joined);
                return Followup::default();
            }
            _ => {}
        }
        let after = match (kind, msg) {
            (PeerKind::Member(pk), WireMsg::Submit(p)) => {
                // Test hook: a host that swallows valid submissions (OPEN-1).
                let dropping = cfg!(debug_assertions) && room.fault_armed == Some("drop");
                if !dropping {
                    let sig = p.author_sig.clone();
                    let res = if room.allow_submit(&pk) {
                        room.host_submit(&ev, pk, p)
                    } else {
                        Err("you're sending too fast")
                    };
                    if let (Err(reason), Role::Host { peers }) = (res, &room.role) {
                        if let Some(peer) = peers.get(&pk) {
                            peer.send(WireMsg::Refused {
                                author_sig: sig,
                                reason: reason.to_string(),
                            });
                        }
                    }
                }
                After::Nothing
            }
            (PeerKind::Member(_), WireMsg::Leave { .. }) => After::Gone("left"),
            (PeerKind::Host, WireMsg::Refused { author_sig, reason }) => {
                if let Some(kind) = room.pending.refused(&author_sig) {
                    let reason: String = clean(&reason).chars().take(100).collect();
                    let what = kind.as_str();
                    room.system(&ev, format!("⚠ your {what} wasn't accepted: {reason}"));
                }
                After::Nothing
            }
            (PeerKind::Host, WireMsg::Removed { room_id: rid, reason }) if rid == room_id => {
                let reason: String = clean(&reason).chars().take(100).collect();
                After::Nuke(reason, false)
            }
            (PeerKind::Host, WireMsg::CallInfo { call_id, epoch, nonce, ct, participants }) => {
                // Not evidence of anything if it doesn't open: no call, then.
                let _ = room.on_call_info(&ev, (call_id, epoch), (&nonce, &ct), participants);
                After::Nothing
            }
            (PeerKind::Host, WireMsg::Block(b)) => match room.member_block(&ev, &b) {
                Ok(()) => After::Nothing,
                Err(e) => {
                    After::Nuke(format!("integrity failure, host may be compromised: {e}"), true)
                }
            },
            (
                PeerKind::Host,
                WireMsg::RadioGo { room_id: rid, head, grace_secs, hour, pair_key, sig },
            ) if rid == room_id => After::Radio {
                head,
                grace: grace_secs,
                hour,
                pair_key: zeroize::Zeroizing::new(pair_key),
                sig,
            },
            (PeerKind::Host, WireMsg::Nuke { room_id: rid, sig }) => {
                if rid == room_id && verify_nuke(&room.chain.host_pk, &rid, &sig) {
                    After::Nuke("host nuked the room".into(), false)
                } else {
                    After::Nothing
                }
            }
            _ => After::Nothing,
        };
        match after {
            After::Nothing => {}
            After::Gone(why) => self.peer_gone(room_id, kind, why),
            After::Nuke(reason, tell) => self.nuke(&room_id, &reason, tell),
            After::Radio { head, grace, hour, pair_key, sig } => {
                self.radio_go(&room_id, head, grace, hour, &pair_key, &sig)
            }
        }
        Followup::default()
    }

    /// Background hash check of a received file finished.
    pub fn file_verified(&mut self, room_id: RoomId, file_id: [u8; 16], res: anyhow::Result<()>) {
        let ev = self.events.clone();
        let Some(room) = self.rooms.get_mut(&room_id) else { return };
        let Some(e) = room.files.get_mut(&file_id) else { return };
        let (no, name) = (e.no, e.name.clone());
        let line = match res {
            Ok(()) => {
                e.state = FileState::Ready;
                format!("📎 #{no} '{name}' ready — /save {no} [path]")
            }
            Err(err) => {
                e.fail(err.to_string());
                format!("📎 #{no} '{name}' failed verification: {err}")
            }
        };
        room.system(&ev, line);
    }

    /// One particular connection broke. In a room that allows coming back,
    /// the grace window (counted from when we last heard from them) decides;
    /// otherwise it's a drop.
    pub fn connection_lost(&mut self, room_id: RoomId, kind: PeerKind, conn: u64) {
        let ev = self.events.clone();
        let Some(room) = self.rooms.get_mut(&room_id) else { return };
        let waits = room.cfg.resume && room.radio.is_none();
        let current = match (&room.role, kind) {
            (Role::Host { peers }, PeerKind::Member(pk)) => peers.get(&pk),
            (Role::Member { host }, PeerKind::Host) => Some(host),
            _ => None,
        };
        // Already replaced by a newer connection: old news.
        let Some(last_seen) = current.filter(|p| p.conn == conn).map(|p| p.last_seen) else {
            return;
        };
        if !waits {
            return self.peer_gone(room_id, kind, "connection lost");
        }
        let grace = room.cfg.grace_secs;
        match (&mut room.role, kind) {
            (Role::Host { peers }, PeerKind::Member(pk)) => {
                peers.remove(&pk);
                room.away.insert(pk, last_seen);
                room.call_member_gone(&ev, pk);
                let name = room.name_of(&pk).unwrap_or_else(|| "?".into());
                room.system(&ev, format!("{name} lost the connection; waiting up to {grace}s"));
            }
            (Role::Member { host }, _) => {
                *host = Peer::dead(last_seen);
                room.lost = Some(last_seen);
                // The host takes us out of the call; it tells us about it
                // again when we're back.
                if room.call.take().is_some() {
                    room.emit_call(&ev);
                }
                room.system(&ev, format!("connection lost; trying for up to {grace}s to get back"));
                let _ = self.lost_tx.send(room_id);
            }
            _ => {}
        }
        ev.send(IpcEvent::Room { room: room.summary() });
    }

    /// A member or the host is gone for good.
    pub fn peer_gone(&mut self, room_id: RoomId, kind: PeerKind, why: &str) {
        let ev = self.events.clone();
        let Some(room) = self.rooms.get_mut(&room_id) else { return };
        if room.radio.is_some() {
            // Liveness is the radio's business now.
            if let (Role::Host { peers }, PeerKind::Member(pk)) = (&mut room.role, kind) {
                peers.remove(&pk);
            }
            return;
        }
        match kind {
            PeerKind::Host => {
                let reason = format!("host dropped ({why})");
                self.nuke(&room_id, &reason, false);
            }
            PeerKind::Member(pk) => {
                let Role::Host { peers } = &mut room.role else { return };
                let (here, away) = (peers.remove(&pk), room.away.remove(&pk));
                if here.is_none() && away.is_none() {
                    return;
                }
                room.call_member_gone(&ev, pk);
                let name = room.name_of(&pk).unwrap_or_else(|| "?".into());
                match room.cfg.kill_mode {
                    KillMode::AnyMember => {
                        let reason = format!("{name} dropped ({why})");
                        self.nuke(&room_id, &reason, true);
                    }
                    // Members only receive blocks, never the key itself, so
                    // removing them + rotating locks them out going forward.
                    KillMode::HostOnly => self.remove_member(room_id, pk),
                }
            }
        }
    }

    /// Destroy a room: tell peers if asked, drop every connection, wipe keys,
    /// chain and plaintext from memory.
    pub fn nuke(&mut self, room_id: &RoomId, reason: &str, tell_peers: bool) {
        let Some(mut room) = self.rooms.remove(room_id) else { return };
        if let Some(mut r) = room.radio.take() {
            self.radio_farewell(&mut r, reason, tell_peers);
        }
        if tell_peers {
            match &room.role {
                Role::Host { .. } => room.send_all(WireMsg::Nuke {
                    room_id: *room_id,
                    sig: room.me.sign(&nuke_bytes(room_id)),
                }),
                Role::Member { .. } => room.send_all(WireMsg::Leave { room_id: *room_id }),
            }
        }
        self.invites.retain(|_, i| &i.room_id != room_id);
        if let Some(onion) = &room.onion {
            self.net.release(onion.clone());
        }
        self.emit(IpcEvent::Nuked {
            room_id: room_id_hex(room_id),
            name: room.cfg.name.clone(),
            reason: reason.to_string(),
        });
        // Dropping the room zeroizes keys and lines and closes its connections.
        drop(room);
        self.refresh_power();
    }

    pub fn nuke_all(&mut self, reason: &str) {
        self.nukes += 1;
        let ids: Vec<RoomId> = self.rooms.keys().copied().collect();
        for id in ids {
            self.nuke(&id, reason, true);
        }
    }

    /// Runs every second: heartbeats, liveness, sleep detection, invite expiry.
    ///
    /// Each room is its own fault domain: if one room's step panics, that
    /// room is nuked and every other room still gets its heartbeats and its
    /// kill switch.
    pub fn tick(&mut self) {
        let now = Instant::now();
        #[cfg(debug_assertions)]
        if self.fault.as_deref() == Some("tick-task") {
            self.fault = None;
            panic!("injected fault: tick task");
        }

        let slept = self.power.tick();
        if !slept.is_zero() {
            let ids: Vec<RoomId> = self
                .rooms
                .iter()
                .filter(|(_, r)| slept.as_secs() >= r.cfg.grace_secs)
                .map(|(id, _)| *id)
                .collect();
            for id in ids {
                let reason = format!("machine slept {}s, past the grace window", slept.as_secs());
                self.nuke(&id, &reason, true);
            }
        }

        let ev = self.events.clone();
        let ids: Vec<RoomId> = self.rooms.keys().copied().collect();
        for id in ids {
            let Some(room) = self.rooms.get_mut(&id) else { continue };
            match contain(|| tick_room(room, &ev, now)) {
                Ok(due) => {
                    for d in due {
                        let done = contain(|| match d {
                            Due::Gone(kind, why) => self.peer_gone(id, kind, why),
                            Due::Lost(kind, conn) => self.connection_lost(id, kind, conn),
                            Due::Nuke(why) => self.nuke(&id, why, true),
                        });
                        if done.is_err() {
                            self.contained_fault(&id);
                        }
                    }
                }
                Err(()) => self.contained_fault(&id),
            }
        }

        self.radio_tick();
        self.invites.retain(|_, i| i.expires > now);
        // Forget UDP paths whose room or peer is gone.
        let rooms = &self.rooms;
        self.udp_index.retain(|_, (rid, kind)| match (rooms.get(rid).map(|r| &r.role), kind) {
            (Some(Role::Host { peers }), PeerKind::Member(pk)) => peers.contains_key(pk),
            (Some(Role::Member { .. }), PeerKind::Host) => true,
            _ => false,
        });
        self.refresh_power();
    }

    /// A room's code panicked: its state can't be trusted, so destroy it.
    /// Done with the panic already caught, so it never reaches the daemon.
    pub fn contained_fault(&mut self, room_id: &RoomId) {
        // Even the nuke is contained; worst case the room is just dropped.
        if contain(|| self.nuke(room_id, "internal fault (contained)", true)).is_err() {
            self.rooms.remove(room_id);
        }
    }
}

/// What a room's tick found out.
enum Due {
    /// Past the grace window.
    Gone(PeerKind, &'static str),
    /// This connection is no good any more.
    Lost(PeerKind, u64),
    Nuke(&'static str),
}

/// One room's per-second work.
fn tick_room(room: &mut Room, ev: &Events, now: Instant) -> Vec<Due> {
    #[cfg(debug_assertions)]
    if room.fault_armed == Some("tick") {
        panic!("injected fault: room tick");
    }
    room.expire_lines(ev, now);
    if let (true, Some(max)) = (room.is_host(), room.cfg.max_age_secs) {
        if now.duration_since(room.created).as_secs() >= max {
            return vec![Due::Nuke("the room's time is up")];
        }
    }
    if room.radio.is_some() {
        // Heartbeats and liveness run inside the radio (`radio_tick`).
        return Vec::new();
    }
    let grace = Duration::from_secs(room.cfg.grace_secs);
    if now.duration_since(room.last_hb) >= Duration::from_secs(room.cfg.heartbeat_secs()) {
        room.send_all(WireMsg::Heartbeat);
        room.last_hb = now;
    }
    if let Role::Member { host } = &mut room.role {
        if let Some(u) = &mut host.udp {
            u.maybe_ping();
        }
    }
    let mut due = Vec::new();
    let resume = room.cfg.resume;
    let mut look = |kind: PeerKind, p: &Peer| {
        if now.duration_since(p.last_seen) > grace {
            due.push(Due::Gone(kind, "timed out"));
        } else if p.overflowed() && resume {
            due.push(Due::Lost(kind, p.conn));
        } else if p.overflowed() {
            due.push(Due::Gone(kind, "can't keep up"));
        }
    };
    match &room.role {
        Role::Host { peers } => peers.iter().for_each(|(pk, p)| look(PeerKind::Member(*pk), p)),
        // Without a connection only the clock counts.
        Role::Member { .. } if room.lost.is_some_and(|t| now.duration_since(t) <= grace) => {}
        Role::Member { host } => look(PeerKind::Host, host),
    }
    for (pk, since) in &room.away {
        if now.duration_since(*since) > grace {
            due.push(Due::Gone(PeerKind::Member(*pk), "didn't come back"));
        }
    }
    let stale = room.key_msgs >= KEY_MAX_MSGS
        || (room.key_msgs > 0 && now.duration_since(room.key_since) >= KEY_MAX_AGE);
    if room.is_host() && room.members.len() > 1 && stale && room.rotate_key(ev).is_err() {
        due.push(Due::Nuke("key rotation failed"));
    }
    for kind in room.pending.overdue(mono_ms(now)) {
        room.system(ev, pending::warning(kind));
    }
    let stalled: Vec<[u8; 16]> =
        room.files.values().filter(|f| f.stalled(FILE_STALL)).map(|f| f.id).collect();
    for id in stalled {
        if let Some(f) = room.files.get_mut(&id) {
            f.fail("transfer stalled");
            let line = format!("📎 #{} '{}' failed: transfer stalled", f.no, f.name);
            room.system(ev, line);
        }
    }
    due
}
