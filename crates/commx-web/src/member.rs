//! A room member with no I/O of its own: feed it the bytes that arrive from
//! the host, send the bytes it hands back. The browser wires this to a
//! WebSocket; tests wire it to a TCP socket. Same wire protocol as the apps
//! (length-prefixed Noise_XX frames), same chain verification, same crypto.

use anyhow::{anyhow, bail, Context, Result};
use commx_core::chain::{
    call_meta_aad, file_meta_aad, msg_aad, Block, Body, Chain, ChatPlain, FileMeta, Payload,
};
use commx_core::crypto::{open_sealed, room_key_ctx, RoomKey};
use commx_core::pending::{self, Kind, PendingSubmits};
use commx_core::pq::{self, KemKeyPair};
use commx_core::voice::{open_frame, seal_frame, CallMeta};
use rand::{rngs::OsRng, RngCore};
use std::collections::VecDeque;

use crate::media::{FileState, Outgoing, SealedChunk, VoiceOut, WebCall, WebFile, MAX_HELD_BYTES};
use commx_core::identity::{verify, Identity};
use commx_core::invite::{password_key, password_proof, Invite};
use commx_core::ipc::ChatLine;
use commx_core::room::{KillMode, MemberInfo, RoomConfig, MAX_GRACE_SECS, MAX_MEMBERS};
use commx_core::text::{clean, safe_file_name, valid_alias};
use commx_core::timeline::{valid_emoji, Change, Now, Origin, Timeline};
use commx_core::wire::{self, channel_binding, verify_nuke, Caps, WireMsg};
use commx_core::{photo, MAX_TEXT_LEN};
use serde_json::{json, Value};
use std::collections::HashMap;
use zeroize::Zeroizing;

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const MAX_FRAME: usize = 65535;
const TAG: usize = 16;

/// UI events, as JSON objects (`{"ev": ...}`).
pub type Event = Value;

enum Stage {
    /// Waiting for the responder's `e, ee, s, es`.
    /// Also holds this handshake's ephemeral ML-KEM key pair.
    Handshake(Box<snow::HandshakeState>, Box<KemKeyPair>),
    /// Password invite: JoinHello sent, waiting for the host to prove itself.
    HostCheck(Box<Transport>),
    /// Channel up, JoinReq sent, waiting for JoinOk.
    Joining(Box<Transport>),
    Room(Box<Transport>, Box<RoomState>),
    Dead,
}

struct Transport {
    noise: snow::StatelessTransportState,
    tx_nonce: u64,
    rx_nonce: u64,
    hash: Vec<u8>,
}

impl Transport {
    fn seal(&mut self, msg: &WireMsg) -> Result<Vec<u8>> {
        let mut plain = Zeroizing::new(wire::encode(msg));
        if plain.len() > MAX_FRAME - TAG {
            bail!("message too large");
        }
        wire::pad(&mut plain, MAX_FRAME - TAG);
        let mut out = vec![0u8; plain.len() + TAG];
        let n = self.noise.write_message(self.tx_nonce, &plain, &mut out)?;
        self.tx_nonce += 1;
        if self.tx_nonce.is_multiple_of(wire::REKEY_EVERY) {
            self.noise.rekey_outgoing();
        }
        Ok(frame(&out[..n]))
    }

    fn open(&mut self, f: &[u8]) -> Result<WireMsg> {
        let mut plain = Zeroizing::new(vec![0u8; f.len()]);
        let n = self.noise.read_message(self.rx_nonce, f, &mut plain)?;
        self.rx_nonce += 1;
        if self.rx_nonce.is_multiple_of(wire::REKEY_EVERY) {
            self.noise.rekey_incoming();
        }
        wire::decode(&plain[..n])
    }
}

struct RoomState {
    cfg: RoomConfig,
    host: MemberInfo,
    members: Vec<MemberInfo>,
    keys: HashMap<u32, RoomKey>,
    epoch: u32,
    chain: Chain,
    files: HashMap<[u8; 16], WebFile>,
    next_file_no: u32,
    // The submit signature identifies an upload until the file is announced.
    uploads: VecDeque<(Vec<u8>, Outgoing)>,
    call: Option<WebCall>,
    /// Our sealed voice frames waiting for the socket; the oldest are
    /// dropped when it can't keep up (late audio is useless).
    voice_tx: VecDeque<WireMsg>,
    /// Own submissions waiting to come back from the host (OPEN-1).
    pending: PendingSubmits,
    lines: Timeline,
}

/// Voice frames queued before the oldest is dropped (~100 ms).
const VOICE_QUEUE: usize = 5;

fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + bytes.len());
    v.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    v.extend_from_slice(bytes);
    v
}

pub struct Member {
    me: Identity,
    invite: Invite,
    /// `cx2:` invites: Argon2id of the password, used only after HostProof.
    pw_key: Option<Zeroizing<[u8; 32]>>,
    stage: Stage,
    rx: Vec<u8>,
    out: Vec<u8>,
    events: Vec<Event>,
    voice_in: VoiceOut,
    /// Separate from `stage`, which is temporarily swapped out while a frame
    /// is being handled.
    alive: bool,
}

impl Member {
    /// Parse the invite, make a fresh RAM-only alias, and queue the first
    /// handshake message. Nothing is ever stored.
    pub fn new(invite_code: &str, alias: &str, password: Option<&str>) -> Result<Self> {
        let alias = alias.trim();
        if !valid_alias(alias) {
            bail!("an alias is up to 32 bytes: letters, digits and _ - . +");
        }
        let invite = Invite::decode(invite_code)?;
        let pw_key = match (invite.password, password) {
            (false, _) => None,
            (true, None | Some("")) => bail!("this invite needs a password"),
            (true, Some(pw)) => Some(password_key(pw, &invite.room_id, &invite.token)?),
        };
        let params: snow::params::NoiseParams = NOISE_PARAMS.parse()?;
        let kp = snow::Builder::new(params.clone()).generate_keypair()?;
        let private = Zeroizing::new(kp.private);
        let mut hs = snow::Builder::new(params)
            .prologue(wire::NOISE_PROLOGUE)
            .local_private_key(&private)
            .build_initiator()?;
        let mut buf = vec![0u8; MAX_FRAME];
        // Message 1 carries an ephemeral ML-KEM-768 public key (SPEC §7.1).
        let kem = KemKeyPair::generate();
        let n = hs.write_message(kem.public_bytes(), &mut buf)?;
        let mut m = Self {
            me: Identity::generate(alias),
            invite,
            pw_key,
            stage: Stage::Handshake(Box::new(hs), Box::new(kem)),
            rx: Vec::new(),
            out: frame(&buf[..n]),
            events: Vec::new(),
            voice_in: VoiceOut::default(),
            alive: true,
        };
        m.event(json!({"ev": "status", "text": "connecting…"}));
        Ok(m)
    }

    pub fn fingerprint(&self) -> String {
        self.me.fingerprint()
    }

    /// Bytes to send to the host (drains the queue), everything included.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        self.take(true, usize::MAX)
    }

    /// Bytes to send: control frames always; queued voice if `media`; file
    /// chunks up to about `bulk_budget` bytes. Frames are sealed here, in the
    /// order they're returned, because Noise nonces must arrive in sequence.
    pub fn take(&mut self, media: bool, bulk_budget: usize) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.out);
        if let Stage::Room(t, room) = &mut self.stage {
            if media {
                while let Some(m) = room.voice_tx.pop_front() {
                    if let Ok(b) = t.seal(&m) {
                        out.extend(b);
                    }
                }
            }
            let start = out.len();
            let room_id = room.chain.room_id;
            while out.len() - start < bulk_budget {
                let Some((_, up)) = room.uploads.front_mut() else { break };
                // Chunks follow the host's sequenced announcement, never precede it.
                if !room.files.contains_key(&up.file_id) {
                    break;
                }
                match up.next_chunk() {
                    Ok(Some(SealedChunk { idx, nonce, ct })) => {
                        let file_id = up.file_id;
                        if let Ok(b) =
                            t.seal(&WireMsg::FileChunk { room_id, file_id, idx, nonce, ct })
                        {
                            out.extend(b);
                        }
                        if let Some(f) = room.files.get_mut(&file_id) {
                            f.got = idx + 1;
                        }
                    }
                    _ => {
                        let done = room.uploads.pop_front().map(|(_, u)| u.file_id);
                        if let Some(f) = done.and_then(|id| room.files.get_mut(&id)) {
                            f.state = FileState::Sent;
                            let line = format!("📎 #{} sent", f.no);
                            self.events.push(system_line(line));
                        }
                        self.events.push(files_event(room));
                    }
                }
            }
        }
        out
    }

    /// File chunks still waiting to be sent?
    pub fn bulk_pending(&self) -> bool {
        matches!(&self.stage, Stage::Room(_, room) if !room.uploads.is_empty())
    }

    /// Voice frames for the page to decode (see `media::VoiceOut`).
    pub fn take_voice(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.voice_in.0)
    }

    /// Events for the UI (drains the queue).
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    pub fn is_dead(&self) -> bool {
        !self.alive
    }

    fn event(&mut self, e: Event) {
        self.events.push(e);
    }

    fn die(&mut self, reason: &str) {
        self.stage = Stage::Dead; // drops (and wipes) room keys
        if self.alive {
            self.alive = false;
            self.event(json!({"ev": "nuked", "reason": reason}));
        }
    }

    /// The connection to the host closed: for a member that's a host drop.
    pub fn on_close(&mut self) {
        self.die("host dropped (connection lost)");
    }

    /// Bytes from the host. Never panics on hostile input; any protocol or
    /// integrity failure ends the room.
    pub fn on_bytes(&mut self, data: &[u8]) {
        if self.is_dead() {
            return;
        }
        self.rx.extend_from_slice(data);
        loop {
            if self.rx.len() < 4 {
                return;
            }
            let len = u32::from_be_bytes(self.rx[..4].try_into().unwrap()) as usize;
            if len > MAX_FRAME {
                return self.die("protocol error: oversized frame");
            }
            if self.rx.len() < 4 + len {
                return;
            }
            let f: Vec<u8> = self.rx.drain(..4 + len).skip(4).collect();
            if let Err(e) = self.on_frame(&f) {
                return self.die(&format!("integrity failure: {e}"));
            }
            if self.is_dead() {
                return;
            }
        }
    }

    fn on_frame(&mut self, f: &[u8]) -> Result<()> {
        match std::mem::replace(&mut self.stage, Stage::Dead) {
            Stage::Handshake(mut hs, kem) => {
                let mut buf = Zeroizing::new(vec![0u8; MAX_FRAME]);
                let got = hs.read_message(f, &mut buf).context("handshake")?;
                if got != wire::HANDSHAKE_MSG2_PAYLOAD {
                    bail!("unexpected handshake payload (host runs another commx version?)");
                }
                let theirs = Zeroizing::new(buf[..wire::HANDSHAKE_SECRET_LEN].to_vec());
                let kem_ss = kem
                    .decapsulate(&buf[wire::HANDSHAKE_SECRET_LEN..got])
                    .ok_or_else(|| anyhow!("bad ML-KEM ciphertext"))?;
                let mut mine = Zeroizing::new([0u8; wire::HANDSHAKE_SECRET_LEN]);
                OsRng.fill_bytes(&mut mine[..]);
                let n = hs.write_message(&mine[..], &mut buf)?;
                self.out.extend(frame(&buf[..n]));
                let hash = hs.get_handshake_hash().to_vec();
                // Hybrid keys, exactly as the daemon derives them. The
                // browser has no UDP path, so it only needs the Noise keys.
                let keys = pq::channel_keys(&hash, &theirs, &mine[..], &kem_ss);
                let mut noise = hs.into_stateless_transport_mode()?;
                noise.rekey_manually(Some(&keys.i2r[..]), Some(&keys.r2i[..]));
                let mut t = Transport { noise, tx_nonce: 0, rx_nonce: 0, hash };
                if self.pw_key.is_some() {
                    // Nothing derived from the password goes out until the
                    // host proves itself on this channel.
                    let hello = WireMsg::JoinHello {
                        room_id: self.invite.room_id,
                        token: self.invite.token,
                    };
                    self.out.extend(t.seal(&hello)?);
                    self.event(json!({"ev": "status", "text": "checking host…"}));
                    self.stage = Stage::HostCheck(Box::new(t));
                } else {
                    self.send_join(t)?;
                }
            }
            Stage::HostCheck(mut t) => {
                match t.open(f)? {
                    WireMsg::HostProof { host, sig } => {
                        if host.id != self.invite.host
                            || !verify(&host.id.sign_pk, &channel_binding(&t.hash, "host"), &sig)
                        {
                            bail!("host failed identity proof");
                        }
                        self.send_join(*t)?;
                    }
                    WireMsg::JoinDenied { reason } => {
                        self.event(json!({"ev": "error", "msg": format!("join denied: {}", clean(&reason))}));
                        self.alive = false;
                    }
                    _ => bail!("unexpected reply from host"),
                }
            }
            Stage::Joining(mut t) => match t.open(f)? {
                WireMsg::JoinWait => {
                    self.event(
                        json!({"ev": "status", "text": "waiting for the host to let you in…"}),
                    );
                    self.stage = Stage::Joining(t);
                }
                WireMsg::JoinOk {
                    cfg,
                    host,
                    host_sig,
                    epoch,
                    sealed_key,
                    members,
                    next_seq,
                    head,
                    ..
                } => {
                    // The invite pins the host's keys; the signature pins them to this channel.
                    if host.id != self.invite.host {
                        bail!("host identity doesn't match the invite");
                    }
                    if !verify(&host.id.sign_pk, &channel_binding(&t.hash, "host"), &host_sig) {
                        bail!("host failed identity proof");
                    }
                    if cfg.grace_secs > MAX_GRACE_SECS || members.len() > MAX_MEMBERS {
                        bail!("unreasonable room settings");
                    }
                    let room_id = self.invite.room_id;
                    let key = RoomKey::from_bytes(
                        &open_sealed(&self.me, &sealed_key, &room_key_ctx(&room_id, epoch))
                            .map_err(|_| anyhow!("can't open room key"))?,
                    )?;
                    // Settings are signed as sent; only the display is scrubbed.
                    let chain = Chain::resume(room_id, host.id.sign_pk, &cfg, next_seq, head);
                    let mut cfg = cfg;
                    cfg.name = clean(&cfg.name);
                    let host = MemberInfo { name: clean(&host.name), id: host.id };
                    let members: Vec<MemberInfo> = members
                        .into_iter()
                        .map(|m| MemberInfo { name: clean(&m.name), id: m.id })
                        .collect();
                    let room = RoomState {
                        chain,
                        keys: HashMap::from([(epoch, key)]),
                        epoch,
                        cfg,
                        host,
                        members,
                        files: HashMap::new(),
                        next_file_no: 0,
                        uploads: VecDeque::new(),
                        call: None,
                        voice_tx: VecDeque::new(),
                        pending: PendingSubmits::default(),
                        lines: Timeline::default(),
                    };
                    self.event(json!({
                        "ev": "joined",
                        "name": room.cfg.name,
                        "kill_mode": if room.cfg.kill_mode == KillMode::AnyMember { "any-member" } else { "host-only" },
                        "grace_secs": room.cfg.grace_secs,
                        "is_dm": room.cfg.is_dm,
                        "announce_only": room.cfg.announce_only,
                        "ttl_secs": room.cfg.ttl_secs,
                        "host": room.host.name,
                        "host_fp": room.host.id.fingerprint(),
                        "me": self.me.name,
                        "fp": self.me.fingerprint(),
                    }));
                    self.emit_members(&room);
                    self.stage = Stage::Room(t, Box::new(room));
                }
                WireMsg::JoinDenied { reason } => {
                    self.event(
                        json!({"ev": "error", "msg": format!("join denied: {}", clean(&reason))}),
                    );
                    self.alive = false;
                }
                _ => bail!("unexpected reply from host"),
            },
            Stage::Room(mut t, mut room) => {
                match t.open(f)? {
                    WireMsg::Block(b) => self.apply_block(&mut room, &b)?,
                    // Liveness is event-driven: answer the host's heartbeat
                    // instead of relying on timers, which browsers throttle
                    // in background tabs. The same beat checks for
                    // submissions the host never sequenced.
                    WireMsg::Heartbeat => {
                        self.out.extend(t.seal(&WireMsg::Heartbeat)?);
                        for kind in room.pending.overdue(commx_core::now_ms()) {
                            self.system(pending::warning(kind));
                        }
                        // A dropped announcement must not keep file bytes
                        // alive or prevent later uploads from starting.
                        room.uploads.retain(|(sig, u)| {
                            room.files.contains_key(&u.file_id) || room.pending.waiting(sig)
                        });
                    }
                    WireMsg::Nuke { room_id, sig } => {
                        if room_id == self.invite.room_id
                            && verify_nuke(&room.chain.host_pk, &room_id, &sig)
                        {
                            self.die("host nuked the room");
                            return Ok(());
                        }
                    }
                    WireMsg::Refused { author_sig, reason } => {
                        if let Some(kind) = room.pending.refused(&author_sig) {
                            let reason: String = clean(&reason).chars().take(100).collect();
                            self.system(format!(
                                "⚠ your {} wasn't accepted: {reason}",
                                kind.as_str()
                            ));
                            if kind == Kind::File {
                                // Its announcement isn't coming.
                                room.uploads.retain(|(sig, _)| *sig != author_sig);
                            }
                        }
                    }
                    WireMsg::Removed { room_id, reason } if room_id == self.invite.room_id => {
                        let reason: String = clean(&reason).chars().take(100).collect();
                        self.die(&reason);
                        return Ok(());
                    }
                    WireMsg::CallInfo { call_id, epoch, nonce, ct, participants } => {
                        let who: Vec<[u8; 32]> = participants
                            .into_iter()
                            .filter(|pk| Self::name_of(&room, pk).is_some())
                            .collect();
                        let host = room.host.id.sign_pk;
                        let aad = call_meta_aad(&room.chain.room_id, epoch, &host, &call_id);
                        let meta = room
                            .keys
                            .get(&epoch)
                            .and_then(|k| k.decrypt(&nonce, &ct, &aad).ok())
                            .and_then(|p| postcard::from_bytes::<CallMeta>(&p).ok());
                        if let (Some(meta), None, false) = (meta, &room.call, who.is_empty()) {
                            room.call = Some(WebCall::new(call_id, meta.key, who));
                            self.system("📞 a call is running — press Join call".into());
                            self.emit_call(&room);
                        }
                    }
                    WireMsg::FileChunk { file_id, idx, nonce, ct, .. } => {
                        let me = self.me.public().sign_pk;
                        if let Some(f) = room.files.get_mut(&file_id).filter(|f| f.author != me) {
                            let changed = f.store_chunk(&file_id, idx, &nonce, &ct);
                            if changed || f.got % 32 == 0 {
                                if changed {
                                    let line = match &f.state {
                                        FileState::Ready => {
                                            format!("📎 #{} '{}' ready to save", f.no, f.name)
                                        }
                                        s => format!("📎 #{} {}", f.no, s.label(f.got, f.chunks)),
                                    };
                                    self.event(system_line(line));
                                }
                                self.event(files_event(&room));
                            }
                        }
                    }
                    WireMsg::CallPresence { call_id, member, joined, .. } => {
                        let name = Self::name_of(&room, &member).unwrap_or_else(|| "?".into());
                        if let Some(c) = room.call.as_mut().filter(|c| c.id == call_id) {
                            if c.set(member, joined) {
                                if c.participants.is_empty() {
                                    room.call = None;
                                    self.system("📞 call ended".into());
                                } else {
                                    self.system(format!(
                                        "📞 {name} {} the call",
                                        if joined { "joined" } else { "left" }
                                    ));
                                }
                                self.emit_call(&room);
                            }
                        }
                    }
                    WireMsg::Voice { call_id, from, seq, nonce, ct, .. } => {
                        let me = self.me.public().sign_pk;
                        let room_id = room.chain.room_id;
                        if let Some(c) = room
                            .call
                            .as_mut()
                            .filter(|c| c.id == call_id && c.has(&from) && c.has(&me))
                        {
                            if c.replay.entry(from).or_default().check(seq) {
                                if let Ok(opus) =
                                    open_frame(&c.key, &room_id, &call_id, &from, seq, &nonce, &ct)
                                {
                                    c.replay.entry(from).or_default().commit(seq);
                                    let name =
                                        Self::name_of(&room, &from).unwrap_or_else(|| "?".into());
                                    self.voice_in.push(&name, seq, &opus);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                self.stage = Stage::Room(t, room);
            }
            Stage::Dead => {}
        }
        Ok(())
    }

    /// Send JoinReq (or, for password invites, JoinReqPw) and wait for JoinOk.
    fn send_join(&mut self, mut t: Transport) -> Result<()> {
        let room_id = self.invite.room_id;
        let token = self.invite.token;
        let member = MemberInfo { name: self.me.name.clone(), id: self.me.public() };
        let sig = self.me.sign(&channel_binding(&t.hash, "member"));
        let req = match &self.pw_key {
            None => WireMsg::JoinReq { caps: Caps::OURS, room_id, token, member, sig },
            Some(k) => WireMsg::JoinReqPw {
                caps: Caps::OURS,
                room_id,
                token,
                member,
                sig,
                proof: password_proof(k, &t.hash),
            },
        };
        self.out.extend(t.seal(&req)?);
        self.event(json!({"ev": "status", "text": "joining…"}));
        self.stage = Stage::Joining(Box::new(t));
        Ok(())
    }

    fn name_of(room: &RoomState, pk: &[u8; 32]) -> Option<String> {
        room.members.iter().find(|m| &m.id.sign_pk == pk).map(|m| m.name.clone())
    }

    fn system(&mut self, text: String) {
        self.event(system_line(text));
    }

    fn emit_call(&mut self, room: &RoomState) {
        let e = call_event(&self.me.public().sign_pk, room);
        self.event(e);
    }

    fn emit_members(&mut self, room: &RoomState) {
        let names: Vec<&str> = room.members.iter().map(|m| m.name.as_str()).collect();
        self.event(json!({"ev": "members", "members": names}));
    }

    fn apply_block(&mut self, room: &mut RoomState, block: &Block) -> Result<()> {
        room.chain.verify_append(block)?;
        let p: &Payload = &block.payload;
        let from_host = p.author == room.host.id.sign_pk;
        let me_pk = self.me.public().sign_pk;
        if p.author == me_pk {
            room.pending.confirm(&p.author_sig);
        }
        match &p.body {
            Body::Msg { nonce, ct } => {
                let from = Self::name_of(room, &p.author)
                    .ok_or_else(|| anyhow!("message from non-member"))?;
                let key = room.keys.get(&p.epoch).ok_or_else(|| anyhow!("unknown key epoch"))?;
                let plain =
                    key.decrypt(nonce, ct, &msg_aad(&room.chain.room_id, p.epoch, &p.author))?;
                let msg: ChatPlain = postcard::from_bytes(&plain)?;
                let o = Origin {
                    author: p.author,
                    name: from,
                    mine: p.author == me_pk,
                    seq: block.seq,
                    ts_min: p.ts_min,
                };
                let changes = room.lines.apply(o, msg, room.cfg.ttl_secs, now());
                self.show(changes);
            }
            Body::KeyRotate { new_epoch, sealed } => {
                if !from_host {
                    bail!("key rotation not from host");
                }
                let (_, s) = sealed
                    .iter()
                    .find(|(pk, _)| *pk == me_pk)
                    .ok_or_else(|| anyhow!("excluded from key rotation"))?;
                let key = RoomKey::from_bytes(&open_sealed(
                    &self.me,
                    s,
                    &room_key_ctx(&room.chain.room_id, *new_epoch),
                )?)?;
                room.keys.insert(*new_epoch, key);
                room.epoch = *new_epoch;
                let e = *new_epoch;
                room.keys.retain(|k, _| k.saturating_add(1) >= e);
                self.system(format!("room key rotated (epoch {new_epoch})"));
            }
            Body::Join { member } => {
                if !from_host {
                    bail!("join not from host");
                }
                let member = MemberInfo { name: clean(&member.name), id: member.id };
                if !room.members.iter().any(|m| m.id == member.id) {
                    room.members.push(member.clone());
                }
                self.system(format!("{} joined [{}]", member.name, member.id.fingerprint()));
                self.emit_members(room);
            }
            Body::Leave { sign_pk } => {
                if !from_host {
                    bail!("leave not from host");
                }
                let name = Self::name_of(room, sign_pk).unwrap_or_else(|| "?".into());
                room.members.retain(|m| &m.id.sign_pk != sign_pk);
                self.system(format!("{name} dropped"));
                self.emit_members(room);
            }
            Body::File { nonce, ct, file_id } => {
                let from = Self::name_of(room, &p.author)
                    .ok_or_else(|| anyhow!("file from non-member"))?;
                let key = room.keys.get(&p.epoch).ok_or_else(|| anyhow!("unknown key epoch"))?;
                let plain = key.decrypt(
                    nonce,
                    ct,
                    &file_meta_aad(&room.chain.room_id, p.epoch, &p.author, file_id),
                )?;
                let mut meta: FileMeta = postcard::from_bytes(&plain)?;
                if !meta.is_consistent() {
                    bail!("bad file metadata");
                }
                if room.files.contains_key(file_id) {
                    bail!("duplicate file id");
                }
                // Peer-chosen; it ends up as a download name. One safe component.
                meta.name = safe_file_name(&meta.name);
                room.next_file_no = room.next_file_no.saturating_add(1);
                let no = room.next_file_no;
                let held: u64 = room.files.values().map(WebFile::held).sum();
                let f = if p.author == me_pk {
                    let mut f = WebFile::incoming(no, p.author, from.clone(), &meta, u64::MAX);
                    // We gave up on an announcement that took too long.
                    let ours = room.uploads.iter().any(|(_, u)| u.file_id == *file_id);
                    f.state = if ours {
                        FileState::Sending
                    } else {
                        FileState::Failed("the host took too long".into())
                    };
                    f
                } else {
                    WebFile::incoming(
                        no,
                        p.author,
                        from.clone(),
                        &meta,
                        MAX_HELD_BYTES.saturating_sub(held),
                    )
                };
                let note = match &f.state {
                    FileState::Failed(why) => format!(" — {why}"),
                    _ => String::new(),
                };
                room.files.insert(*file_id, f);
                self.system(format!(
                    "📎 {from} is sharing #{no} '{}' ({}){note}",
                    meta.name,
                    human_size(meta.size)
                ));
                self.event(files_event(room));
            }
            Body::Call { call_id, nonce, ct } => {
                let from = Self::name_of(room, &p.author)
                    .ok_or_else(|| anyhow!("call from non-member"))?;
                let key = room.keys.get(&p.epoch).ok_or_else(|| anyhow!("unknown key epoch"))?;
                let plain = key.decrypt(
                    nonce,
                    ct,
                    &call_meta_aad(&room.chain.room_id, p.epoch, &p.author, call_id),
                )?;
                let meta: CallMeta = postcard::from_bytes(&plain)?;
                room.pending.forget(Kind::Call);
                room.call = Some(WebCall::new(*call_id, meta.key, vec![p.author]));
                let hint = if p.author == me_pk { "you're in" } else { "press Join call" };
                self.system(format!("📞 {from} started a call — {hint}"));
                self.emit_call(room);
            }
        }
        Ok(())
    }

    /// Queue a chat message. It shows up when the host's block comes back,
    /// so everyone sees the same order.
    pub fn send_text(&mut self, text: &str, reply_to: Option<u64>) -> Result<()> {
        let text = checked(text)?;
        self.send_chat(&ChatPlain::Text { text, reply_to, ttl_secs: None })
    }

    /// Toggle an emoji on line `id`.
    pub fn react(&mut self, id: u64, emoji: &str) -> Result<()> {
        if !valid_emoji(emoji) {
            bail!("that isn't one emoji");
        }
        self.send_chat(&ChatPlain::React { target: id, emoji: emoji.to_string() })
    }

    /// Change one of our own lines.
    pub fn edit(&mut self, id: u64, text: &str) -> Result<()> {
        let text = checked(text)?;
        self.send_chat(&ChatPlain::Edit { target: id, text })
    }

    pub fn delete(&mut self, id: u64) -> Result<()> {
        self.send_chat(&ChatPlain::Delete { target: id })
    }

    /// Call about once a second: messages with a timer run out.
    pub fn tick(&mut self) {
        let Stage::Room(_, room) = &mut self.stage else { return };
        let gone = room.lines.expire(now().mono_ms);
        self.show(gone);
    }

    fn show(&mut self, changes: Vec<Change>) {
        for c in changes {
            self.event(match c {
                Change::New(l) => line_event("line", &l),
                Change::Edited(l) => line_event("line_changed", &l),
                Change::Gone(id) => json!({"ev": "line_gone", "id": id}),
            });
        }
    }

    fn send_chat(&mut self, msg: &ChatPlain) -> Result<()> {
        let Stage::Room(t, room) = &mut self.stage else { bail!("not in a room") };
        if room.cfg.announce_only {
            bail!("only the host can write in this room");
        }
        let key = room.keys.get(&room.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let plain = Zeroizing::new(postcard::to_allocvec(msg)?);
        let me_pk = self.me.public().sign_pk;
        let (nonce, ct) = key.encrypt(&plain, &msg_aad(&room.chain.room_id, room.epoch, &me_pk))?;
        let payload = Payload::new(&self.me, &room.chain, room.epoch, Body::Msg { nonce, ct });
        room.pending.track(&payload.author_sig, Kind::Message, commx_core::now_ms());
        let bytes = t.seal(&WireMsg::Submit(payload))?;
        self.out.extend(bytes);
        Ok(())
    }

    /// Share a file with the room. Its chunks go out through `take`.
    /// Photos lose their hidden metadata first. False: not sent, because it
    /// may have some that we can't remove; `as_is` sends it anyway.
    pub fn send_file(&mut self, name: &str, data: Vec<u8>, as_is: bool) -> Result<bool> {
        let before = data.len();
        let small = before as u64 <= photo::MAX_PHOTO;
        let data = match photo::strip(&data).filter(|_| small && !as_is) {
            Some(mut clean) => std::mem::take(&mut *clean),
            None if !as_is && photo::may_say_where(&data, name) => return Ok(false),
            None => data,
        };
        if data.len() < before {
            self.system(format!(
                "removed hidden photo data (place, camera, time) from '{}'",
                safe_file_name(name)
            ));
        }
        let Stage::Room(t, room) = &mut self.stage else { bail!("not in a room") };
        let mut file_id = [0u8; 16];
        OsRng.fill_bytes(&mut file_id);
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut key[..]);
        let (meta, up) = Outgoing::prepare(safe_file_name(name), data, file_id, *key)?;
        let rkey = room.keys.get(&room.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let me_pk = self.me.public().sign_pk;
        let plain = Zeroizing::new(postcard::to_allocvec(&meta)?);
        let (nonce, ct) = rkey
            .encrypt(&plain, &file_meta_aad(&room.chain.room_id, room.epoch, &me_pk, &file_id))?;
        let payload =
            Payload::new(&self.me, &room.chain, room.epoch, Body::File { file_id, nonce, ct });
        let signature = payload.author_sig.clone();
        self.out.extend(t.seal(&WireMsg::Submit(payload))?);
        room.pending.track(&signature, Kind::File, commx_core::now_ms());
        room.uploads.push_back((signature, up));
        Ok(true)
    }

    /// Decrypted, hash-verified contents of file `no`, if it's ready.
    pub fn file_bytes(&self, no: u32) -> Option<Vec<u8>> {
        let Stage::Room(_, room) = &self.stage else { return None };
        room.files.values().find(|f| f.no == no).and_then(|f| f.bytes()).map(<[u8]>::to_vec)
    }

    pub fn file_name(&self, no: u32) -> Option<String> {
        let Stage::Room(_, room) = &self.stage else { return None };
        room.files.values().find(|f| f.no == no).map(|f| f.name.clone())
    }

    /// Start a call (we're in it once the host sequences it).
    pub fn start_call(&mut self) -> Result<()> {
        let Stage::Room(t, room) = &mut self.stage else { bail!("not in a room") };
        if room.call.is_some() {
            bail!("a call is already running here");
        }
        if room.cfg.announce_only {
            bail!("only the host can start calls in this room");
        }
        let mut call_id = [0u8; 16];
        OsRng.fill_bytes(&mut call_id);
        let mut meta = CallMeta { key: [0; 32] };
        OsRng.fill_bytes(&mut meta.key);
        let key = room.keys.get(&room.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let me_pk = self.me.public().sign_pk;
        let plain = Zeroizing::new(postcard::to_allocvec(&meta)?);
        let (nonce, ct) =
            key.encrypt(&plain, &call_meta_aad(&room.chain.room_id, room.epoch, &me_pk, &call_id))?;
        let payload =
            Payload::new(&self.me, &room.chain, room.epoch, Body::Call { call_id, nonce, ct });
        room.pending.track(&payload.author_sig, Kind::Call, commx_core::now_ms());
        self.out.extend(t.seal(&WireMsg::Submit(payload))?);
        Ok(())
    }

    /// Join (true) or leave (false) the room's running call.
    pub fn set_in_call(&mut self, joined: bool) -> Result<()> {
        let me = self.me.public().sign_pk;
        let Stage::Room(t, room) = &mut self.stage else { bail!("not in a room") };
        let call = room.call.as_mut().ok_or_else(|| anyhow!("no call in this room"))?;
        let msg = WireMsg::CallPresence {
            room_id: room.chain.room_id,
            call_id: call.id,
            member: me,
            joined,
        };
        self.out.extend(t.seal(&msg)?);
        if call.set(me, joined) {
            if call.participants.is_empty() {
                room.call = None;
            }
            room.voice_tx.clear();
            self.events.push(call_event(&me, room));
        }
        Ok(())
    }

    /// One 20 ms Opus packet from our microphone (silence included).
    pub fn send_voice(&mut self, opus: &[u8]) -> Result<()> {
        let me = self.me.public().sign_pk;
        let Stage::Room(_, room) = &mut self.stage else { return Ok(()) };
        let room_id = room.chain.room_id;
        let Some(call) = room.call.as_mut().filter(|c| c.has(&me)) else { return Ok(()) };
        call.my_seq += 1;
        let seq = call.my_seq;
        let (nonce, ct) = seal_frame(&call.key, &room_id, &call.id, &me, seq, opus)?;
        room.voice_tx.push_back(WireMsg::Voice {
            room_id,
            call_id: call.id,
            from: me,
            seq,
            nonce,
            ct,
        });
        while room.voice_tx.len() > VOICE_QUEUE {
            room.voice_tx.pop_front();
        }
        Ok(())
    }

    /// Leave voluntarily: tell the host, then wipe.
    pub fn leave(&mut self) {
        if let Stage::Room(t, room) = &mut self.stage {
            if let Ok(b) = t.seal(&WireMsg::Leave { room_id: room.chain.room_id }) {
                self.out.extend(b);
            }
        }
        self.die("you left");
    }
}

fn system_line(text: String) -> Event {
    line_event("line", &ChatLine::system(text))
}

fn line_event(ev: &str, l: &ChatLine) -> Event {
    let mut v = serde_json::to_value(l).unwrap_or_default();
    v["ev"] = ev.into();
    v
}

fn now() -> Now {
    Now { mono_ms: commx_core::now_ms(), minute: commx_core::now_minute() }
}

fn checked(text: &str) -> Result<String> {
    let text = text.trim();
    if text.is_empty() {
        bail!("empty message");
    }
    if text.len() > MAX_TEXT_LEN {
        bail!("message too long (max {MAX_TEXT_LEN} bytes)");
    }
    Ok(text.to_string())
}

fn call_event(me: &[u8; 32], room: &RoomState) -> Event {
    let call = room.call.as_ref().map(|c| {
        let names: Vec<String> = c
            .participants
            .iter()
            .map(|pk| Member::name_of(room, pk).unwrap_or_else(|| "?".into()))
            .collect();
        json!({"participants": names, "joined": c.has(me)})
    });
    json!({"ev": "call", "call": call})
}

fn files_event(room: &RoomState) -> Event {
    let mut list: Vec<&WebFile> = room.files.values().collect();
    list.sort_by_key(|f| f.no);
    let list: Vec<Value> = list
        .iter()
        .map(|f| {
            json!({
                "no": f.no, "name": f.name, "size": f.size, "from": f.from,
                "state": f.state.label(f.got, f.chunks), "ready": f.state == FileState::Ready,
            })
        })
        .collect();
    json!({"ev": "files", "list": list})
}

fn human_size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}
