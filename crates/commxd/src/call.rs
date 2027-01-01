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

use cxn::engine::{Network, PeerKind};

use crate::state::{who_is, Room};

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

    pub fn info(&self, net: &Network) -> CallInfo {
        CallInfo {
            participants: self.participants.iter().map(|pk| who_is(net, pk)).collect(),
            joined: self.has(&net.my_pk()),
        }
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

impl Room<'_> {
    pub fn call_info(&self) -> Option<CallInfo> {
        self.chat.call.as_ref().map(|c| c.info(self.net))
    }

    pub fn emit_call(&self) {
        self.ev
            .send(IpcEvent::Call { room_id: room_id_hex(&self.net.id()), call: self.call_info() });
    }

    pub fn open_call_meta(
        &self,
        p: &Payload,
        call_id: &[u8; 16],
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<CallMeta> {
        let aad = call_meta_aad(&p.room_id, p.epoch, &p.author, call_id);
        let plain = self.net.decrypt(p.epoch, nonce, ct, &aad)?;
        Ok(postcard::from_bytes(&plain)?)
    }

    /// A `Body::Call` block: a new call, started by its author.
    pub fn apply_call(
        &mut self,
        author: [u8; 32],
        from: String,
        mine: bool,
        call_id: [u8; 16],
        meta: &CallMeta,
    ) {
        // Two people pressed /call at once and the host took the other one.
        self.net.forget_pending(Kind::Call);
        self.chat.call = Some(Call::new(call_id, Locked::from_bytes(&meta.key), vec![author]));
        let hint = if mine { "you're in" } else { "/call to join" };
        self.system(format!("📞 {from} started a call — {hint}"));
        self.emit_call();
    }

    pub fn start_call(&mut self) -> Result<()> {
        if self.chat.radio.is_some() {
            bail!("radio rooms carry text only");
        }
        if self.chat.call.is_some() {
            bail!("a call is already running here");
        }
        self.net.can_write()?;
        let mut call_id = [0u8; 16];
        OsRng.fill_bytes(&mut call_id);
        let meta = CallMeta { key: *Locked::<32>::random().bytes() };
        let plain = Zeroizing::new(postcard::to_allocvec(&meta)?);
        let aad = call_meta_aad(&self.net.id(), self.net.epoch(), &self.net.my_pk(), &call_id);
        let (nonce, ct) = self.net.encrypt(&plain, &aad)?;
        self.net.post(Kind::Call, Body::Call { call_id, nonce, ct })?;
        Ok(())
    }

    /// Update the roster. Returns true if it changed. Ends the call when empty.
    fn set_presence(&mut self, pk: [u8; 32], joined: bool) -> bool {
        let Some(call) = &mut self.chat.call else { return false };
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
        let name = self.who_is(&pk);
        let empty = self.chat.call.as_ref().is_some_and(|c| c.participants.is_empty());
        if empty {
            self.chat.call = None;
            self.system("📞 call ended");
        } else {
            self.system(format!("📞 {name} {} the call", if joined { "joined" } else { "left" }));
        }
        self.emit_call();
        true
    }

    /// Host: tell everyone about a roster change.
    fn broadcast_presence(&self, call_id: [u8; 16], member: [u8; 32], joined: bool) {
        if self.net.is_host() {
            let room_id = self.net.id();
            self.net.send_all(WireMsg::CallPresence { room_id, call_id, member, joined });
        }
    }

    /// Host: what someone who just came in needs to join the running call.
    pub fn hand_over_call(&self, pk: &[u8; 32]) {
        if let Some(info) = self.call_handover() {
            self.net.send_to(pk, info);
        }
    }

    fn call_handover(&self) -> Option<WireMsg> {
        let call = self.chat.call.as_ref()?;
        let meta = CallMeta { key: *call.key.bytes() };
        let plain = Zeroizing::new(postcard::to_allocvec(&meta).ok()?);
        let epoch = self.net.epoch();
        let aad = call_meta_aad(&self.net.id(), epoch, &self.net.my_pk(), &call.id);
        let (nonce, ct) = self.net.encrypt(&plain, &aad).ok()?;
        Some(WireMsg::CallInfo {
            call_id: call.id,
            epoch,
            nonce,
            ct,
            participants: call.participants.clone(),
        })
    }

    /// Member: the host told us about a call that was running before we came.
    pub fn on_call_info(
        &mut self,
        (call_id, epoch): ([u8; 16], u32),
        (nonce, ct): (&[u8; 24], &[u8]),
        participants: Vec<[u8; 32]>,
    ) -> Result<()> {
        if self.chat.call.as_ref().is_some_and(|c| c.id == call_id) {
            return Ok(());
        }
        let aad = call_meta_aad(&self.net.id(), epoch, &self.net.host().id.sign_pk, &call_id);
        let meta: CallMeta = postcard::from_bytes(&self.net.decrypt(epoch, nonce, ct, &aad)?)?;
        let mut who: Vec<[u8; 32]> = Vec::new();
        for pk in participants {
            if self.net.name_of(&pk).is_some() && !who.contains(&pk) {
                who.push(pk);
            }
        }
        if who.is_empty() {
            return Ok(());
        }
        self.chat.call = Some(Call::new(call_id, Locked::from_bytes(&meta.key), who));
        self.system("📞 a call is running — /call to join");
        self.emit_call();
        Ok(())
    }

    /// Our own join/leave.
    pub fn set_my_presence(&mut self, joined: bool) -> Result<()> {
        let call_id = self.chat.call.as_ref().ok_or_else(|| anyhow!("no call in this room"))?.id;
        let me = self.net.my_pk();
        if self.net.is_host() {
            if self.set_presence(me, joined) {
                self.broadcast_presence(call_id, me, joined);
            }
        } else {
            let room_id = self.net.id();
            self.net.send_all(WireMsg::CallPresence { room_id, call_id, member: me, joined });
            self.set_presence(me, joined);
        }
        Ok(())
    }

    pub fn on_presence(
        &mut self,
        kind: PeerKind,
        call_id: [u8; 16],
        member: [u8; 32],
        joined: bool,
    ) {
        if self.chat.call.as_ref().map(|c| c.id) != Some(call_id) {
            return;
        }
        match kind {
            // Members may only speak for themselves.
            PeerKind::Member(pk) if pk == member => {
                if !self.net.allow_notice(&pk) {
                    // Too often. Tell them how it stands, so we still agree.
                    let joined = self.chat.call.as_ref().is_some_and(|c| c.has(&pk));
                    let room_id = self.net.id();
                    let msg = WireMsg::CallPresence { room_id, call_id, member, joined };
                    return self.net.send_to(&pk, msg);
                }
                if self.set_presence(member, joined) {
                    self.broadcast_presence(call_id, member, joined);
                }
            }
            PeerKind::Host => {
                self.set_presence(member, joined);
            }
            _ => {}
        }
    }

    /// Host: a member's connection went away.
    pub fn call_member_gone(&mut self, pk: [u8; 32]) {
        if let Some(id) = self.chat.call.as_ref().map(|c| c.id) {
            if self.set_presence(pk, false) {
                self.broadcast_presence(id, pk, false);
            }
        }
    }

    /// Our microphone produced a frame.
    pub fn send_voice(&mut self, opus: &[u8]) -> Result<()> {
        let me = self.net.my_pk();
        let room_id = self.net.id();
        let Some(call) = &mut self.chat.call else { return Ok(()) };
        if !call.has(&me) {
            return Ok(());
        }
        call.my_seq += 1;
        let seq = call.my_seq;
        let (nonce, ct) = seal_frame(call.key.bytes(), &room_id, &call.id, &me, seq, opus)?;
        let msg = WireMsg::Voice { room_id, call_id: call.id, from: me, seq, nonce, ct };
        self.net.send_media(msg, |pk| call.has(pk));
        Ok(())
    }

    /// A frame arrived from the network.
    pub fn on_voice(&mut self, kind: PeerKind, msg: WireMsg) {
        let me = self.net.my_pk();
        let room_id = self.net.id();
        let WireMsg::Voice { call_id, from, seq, nonce, ct, .. } = &msg else { return };
        let Some(call) = &mut self.chat.call else { return };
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
        if self.net.is_host() {
            self.net.send_media(msg.clone(), |pk| pk != from && call.has(pk));
        }
        if call.has(&me) {
            let name = self.who_is(from);
            self.ev.send(IpcEvent::VoiceIn {
                room_id: room_id_hex(&room_id),
                from: name,
                seq: *seq,
                opus: hex::encode(&*opus),
            });
        }
    }
}
