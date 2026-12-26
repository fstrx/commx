//! Voice calls inside a room.
//!
//! A call starts with a signed `Body::Call` in the room chain carrying a fresh
//! call key sealed under the room key. Joining/leaving is a `CallPresence`
//! control message; the host keeps the authoritative roster and echoes it to
//! everyone. Frames go member → host → other participants on the media lane,
//! sealed end-to-end with the call key; the host forwards (and, as a member,
//! can listen) but there is no server in the loop.
//!
//! Known limit: frames are authenticated as "someone holding the call key",
//! not per sender. A malicious participant (or host) could inject audio
//! attributed to someone else. Per-frame signatures would double bandwidth.

use anyhow::{anyhow, bail, Result};
use commx_core::chain::{call_meta_aad, Body, Payload};
use commx_core::ipc::{CallInfo, IpcEvent};
use commx_core::pending::Kind;
use commx_core::room_id_hex;
use commx_core::secmem::Locked;
use commx_core::voice::{open_frame, seal_frame, CallMeta, ReplayWindow, MAX_FPS};
use commx_core::wire::WireMsg;
use rand::{rngs::OsRng, RngCore};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use crate::state::{Events, PeerKind, Role, Room};

pub struct Call {
    pub id: [u8; 16],
    key: Locked<32>,
    /// Join order, for display.
    pub participants: Vec<[u8; 32]>,
    my_seq: u64,
    replay: HashMap<[u8; 32], ReplayWindow>,
    rate: HashMap<[u8; 32], (Instant, u32)>,
}

impl Call {
    fn new(id: [u8; 16], key: Locked<32>, participants: Vec<[u8; 32]>) -> Self {
        Self { id, key, participants, my_seq: 0, replay: HashMap::new(), rate: HashMap::new() }
    }

    pub fn has(&self, pk: &[u8; 32]) -> bool {
        self.participants.contains(pk)
    }

    /// Per-sender frames-per-second cap.
    fn rate_ok(&mut self, pk: &[u8; 32]) -> bool {
        let now = Instant::now();
        let (start, n) = self.rate.entry(*pk).or_insert((now, 0));
        if now.duration_since(*start) >= Duration::from_secs(1) {
            *start = now;
            *n = 0;
        }
        *n += 1;
        *n <= MAX_FPS
    }
}

impl Room {
    pub fn call_info(&self) -> Option<CallInfo> {
        let me = self.me.public().sign_pk;
        self.call.as_ref().map(|c| CallInfo {
            participants: c
                .participants
                .iter()
                .map(|pk| {
                    self.members
                        .iter()
                        .find(|m| &m.id.sign_pk == pk)
                        .map_or("?".into(), |m| m.name.clone())
                })
                .collect(),
            joined: c.has(&me),
        })
    }

    pub fn emit_call(&self, ev: &Events) {
        ev.send(IpcEvent::Call { room_id: room_id_hex(&self.id), call: self.call_info() });
    }

    pub fn open_call_meta(
        &self,
        p: &Payload,
        call_id: &[u8; 16],
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<CallMeta> {
        let key =
            self.keys.get(&p.epoch).ok_or_else(|| anyhow!("unknown key epoch {}", p.epoch))?;
        let plain =
            key.decrypt(nonce, ct, &call_meta_aad(&self.id, p.epoch, &p.author, call_id))?;
        Ok(postcard::from_bytes(&plain)?)
    }

    /// A `Body::Call` block: a new call, started by its author.
    pub fn apply_call(
        &mut self,
        ev: &Events,
        p: &Payload,
        call_id: &[u8; 16],
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<()> {
        let meta = self.open_call_meta(p, call_id, nonce, ct)?;
        let from = self
            .members
            .iter()
            .find(|m| m.id.sign_pk == p.author)
            .map(|m| m.name.clone())
            .ok_or_else(|| anyhow!("call from non-member"))?;
        // Two people pressed /call at once and the host took the other one.
        self.pending.forget(Kind::Call);
        self.call = Some(Call::new(*call_id, Locked::from_bytes(&meta.key), vec![p.author]));
        let hint = if p.author == self.me.public().sign_pk { "you're in" } else { "/call to join" };
        self.system(ev, format!("📞 {from} started a call — {hint}"));
        self.emit_call(ev);
        Ok(())
    }

    pub fn start_call(&mut self, ev: &Events) -> Result<()> {
        if self.radio.is_some() {
            bail!("radio rooms carry text only");
        }
        if self.call.is_some() {
            bail!("a call is already running here");
        }
        self.can_write()?;
        let mut call_id = [0u8; 16];
        OsRng.fill_bytes(&mut call_id);
        let meta = CallMeta { key: *Locked::<32>::random().bytes() };
        let key = self.keys.get(&self.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let plain = Zeroizing::new(postcard::to_allocvec(&meta)?);
        let me_pk = self.me.public().sign_pk;
        let (nonce, ct) =
            key.encrypt(&plain, &call_meta_aad(&self.id, self.epoch, &me_pk, &call_id))?;
        let payload =
            Payload::new(&self.me, &self.chain, self.epoch, Body::Call { call_id, nonce, ct });
        match &self.role {
            Role::Host { .. } => self.publish(ev, payload),
            Role::Member { .. } => {
                self.submit(Kind::Call, payload);
                Ok(())
            }
        }
    }

    /// Update the roster. Returns true if it changed. Ends the call when empty.
    fn set_presence(&mut self, ev: &Events, pk: [u8; 32], joined: bool) -> bool {
        let Some(call) = &mut self.call else { return false };
        let changed = if joined {
            if call.has(&pk) {
                false
            } else {
                call.participants.push(pk);
                true
            }
        } else {
            let before = call.participants.len();
            call.participants.retain(|p| *p != pk);
            call.replay.remove(&pk);
            before != call.participants.len()
        };
        if !changed {
            return false;
        }
        let name =
            self.members.iter().find(|m| m.id.sign_pk == pk).map_or("?".into(), |m| m.name.clone());
        let empty = self.call.as_ref().is_some_and(|c| c.participants.is_empty());
        if empty {
            self.call = None;
            self.system(ev, "📞 call ended");
        } else {
            self.system(
                ev,
                format!("📞 {name} {} the call", if joined { "joined" } else { "left" }),
            );
        }
        self.emit_call(ev);
        true
    }

    /// Host: tell everyone about a roster change.
    fn broadcast_presence(&self, call_id: [u8; 16], member: [u8; 32], joined: bool) {
        if let Role::Host { peers } = &self.role {
            let msg = WireMsg::CallPresence { room_id: self.id, call_id, member, joined };
            let msg = std::sync::Arc::new(msg);
            peers.values().for_each(|p| p.send(msg.clone()));
        }
    }

    /// Host: what someone who just came in needs to join the running call.
    pub fn call_handover(&self) -> Option<WireMsg> {
        let call = self.call.as_ref()?;
        let key = self.keys.get(&self.epoch)?;
        let meta = CallMeta { key: *call.key.bytes() };
        let plain = Zeroizing::new(postcard::to_allocvec(&meta).ok()?);
        let me = self.me.public().sign_pk;
        let (nonce, ct) =
            key.encrypt(&plain, &call_meta_aad(&self.id, self.epoch, &me, &call.id)).ok()?;
        Some(WireMsg::CallInfo {
            call_id: call.id,
            epoch: self.epoch,
            nonce,
            ct,
            participants: call.participants.clone(),
        })
    }

    /// Member: the host told us about a call that was running before we came.
    pub fn on_call_info(
        &mut self,
        ev: &Events,
        (call_id, epoch): ([u8; 16], u32),
        (nonce, ct): (&[u8; 24], &[u8]),
        participants: Vec<[u8; 32]>,
    ) -> Result<()> {
        if self.call.as_ref().is_some_and(|c| c.id == call_id) {
            return Ok(());
        }
        let key = self.keys.get(&epoch).ok_or_else(|| anyhow!("unknown key epoch"))?;
        let aad = call_meta_aad(&self.id, epoch, &self.host.id.sign_pk, &call_id);
        let meta: CallMeta = postcard::from_bytes(&key.decrypt(nonce, ct, &aad)?)?;
        let mut who: Vec<[u8; 32]> = Vec::new();
        for pk in participants {
            if self.name_of(&pk).is_some() && !who.contains(&pk) {
                who.push(pk);
            }
        }
        if who.is_empty() {
            return Ok(());
        }
        self.call = Some(Call::new(call_id, Locked::from_bytes(&meta.key), who));
        self.system(ev, "📞 a call is running — /call to join");
        self.emit_call(ev);
        Ok(())
    }

    /// Our own join/leave.
    pub fn set_my_presence(&mut self, ev: &Events, joined: bool) -> Result<()> {
        let call_id = self.call.as_ref().ok_or_else(|| anyhow!("no call in this room"))?.id;
        let me = self.me.public().sign_pk;
        match &self.role {
            Role::Host { .. } => {
                if self.set_presence(ev, me, joined) {
                    self.broadcast_presence(call_id, me, joined);
                }
            }
            Role::Member { host } => {
                host.send(WireMsg::CallPresence { room_id: self.id, call_id, member: me, joined });
                self.set_presence(ev, me, joined);
            }
        }
        Ok(())
    }

    pub fn on_presence(
        &mut self,
        ev: &Events,
        kind: PeerKind,
        call_id: [u8; 16],
        member: [u8; 32],
        joined: bool,
    ) {
        if self.call.as_ref().map(|c| c.id) != Some(call_id) {
            return;
        }
        match kind {
            // Members may only speak for themselves.
            PeerKind::Member(pk) if pk == member => {
                if !self.allow_presence(&pk) {
                    // Too often. Tell them how it stands, so we still agree.
                    let joined = self.call.as_ref().is_some_and(|c| c.has(&pk));
                    if let Role::Host { peers } = &self.role {
                        if let Some(p) = peers.get(&pk) {
                            p.send(WireMsg::CallPresence {
                                room_id: self.id,
                                call_id,
                                member,
                                joined,
                            });
                        }
                    }
                    return;
                }
                if self.set_presence(ev, member, joined) {
                    self.broadcast_presence(call_id, member, joined);
                }
            }
            PeerKind::Host => {
                self.set_presence(ev, member, joined);
            }
            _ => {}
        }
    }

    /// Host: a member's connection went away.
    pub fn call_member_gone(&mut self, ev: &Events, pk: [u8; 32]) {
        if let Some(id) = self.call.as_ref().map(|c| c.id) {
            if self.set_presence(ev, pk, false) {
                self.broadcast_presence(id, pk, false);
            }
        }
    }

    /// Our microphone produced a frame.
    pub fn send_voice(&mut self, opus: &[u8]) -> Result<()> {
        let me = self.me.public().sign_pk;
        let room_id = self.id;
        let Some(call) = &mut self.call else { return Ok(()) };
        if !call.has(&me) {
            return Ok(());
        }
        call.my_seq += 1;
        let seq = call.my_seq;
        let (nonce, ct) = seal_frame(call.key.bytes(), &room_id, &call.id, &me, seq, opus)?;
        let msg = std::sync::Arc::new(WireMsg::Voice {
            room_id,
            call_id: call.id,
            from: me,
            seq,
            nonce,
            ct,
        });
        match &self.role {
            Role::Host { peers } => {
                for (pk, p) in peers {
                    if call.has(pk) {
                        p.send_media(msg.clone());
                    }
                }
            }
            Role::Member { host } => host.send_media(msg),
        }
        Ok(())
    }

    /// A frame arrived from the network.
    pub fn on_voice(&mut self, ev: &Events, kind: PeerKind, msg: WireMsg) {
        let me = self.me.public().sign_pk;
        let room_id = self.id;
        let WireMsg::Voice { call_id, from, seq, nonce, ct, .. } = &msg else { return };
        let Some(call) = &mut self.call else { return };
        if call.id != *call_id || !call.has(from) {
            return;
        }
        match kind {
            PeerKind::Member(pk) if pk == *from => {
                if !call.rate_ok(&pk) {
                    return;
                }
            }
            PeerKind::Host => {}
            _ => return,
        }
        if !call.replay.entry(*from).or_default().check(*seq) {
            return;
        }
        // Drop anything that doesn't authenticate; never relay garbage.
        let Ok(opus) = open_frame(call.key.bytes(), &room_id, call_id, from, *seq, nonce, ct)
        else {
            return;
        };
        // Only now: a forged frame must not move the window.
        if !call.replay.entry(*from).or_default().commit(*seq) {
            return;
        }
        let msg = std::sync::Arc::new(msg.clone());
        if let Role::Host { peers } = &self.role {
            for (pk, p) in peers {
                if pk != from && call.has(pk) {
                    p.send_media(msg.clone());
                }
            }
        }
        if call.has(&me) {
            let name = self
                .members
                .iter()
                .find(|m| &m.id.sign_pk == from)
                .map_or("?".into(), |m| m.name.clone());
            ev.send(IpcEvent::VoiceIn {
                room_id: room_id_hex(&room_id),
                from: name,
                seq: *seq,
                opus: hex::encode(&*opus),
            });
        }
    }
}
