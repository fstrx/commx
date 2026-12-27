//! Daemon state: aliases, live rooms and their peers. Everything here lives in
//! RAM only. Locked with a std mutex and never held across an await.

use anyhow::{anyhow, bail, Result};
use commx_core::chain::{file_meta_aad, Block, Body, Chain, FileMeta, Payload};
use commx_core::crypto::{aead_decrypt, aead_encrypt, open_sealed, room_key_ctx, seal_to, RoomKey};
use commx_core::identity::Identity;
use commx_core::ipc::{AliasInfo, ChatLine, FileInfo, IpcEvent, RoomOpts, RoomSummary};
use commx_core::pending::{Kind, PendingSubmits};
use commx_core::room::{KillMode, MemberInfo, RoomConfig, MAX_GRACE_SECS, MIN_GRACE_SECS};
use commx_core::secmem::Locked;
use commx_core::text::{clean, safe_file_name, valid_name};
use commx_core::timeline::Timeline;
use commx_core::wire::WireMsg;
use commx_core::{room_id_hex, RoomId};
use rand::{rngs::OsRng, RngCore};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot};
use zeroize::Zeroizing;

use crate::admit::{PendingInvite, PwInvite, Waiting};
use crate::call::Call;
use crate::files::{BlobReader, Chunk, FileEntry, FileState, StoreJob};
use crate::power::Power;
use crate::udp::{Outbox, UdpPath};
use cxn::sleep::SleepWatch;
use cxn::transport::Transport;

pub type Shared = Arc<Mutex<Daemon>>;

/// Broadcast of events to every connected client. Events sit in the ring
/// buffer until overwritten, so they're stored sealed under a locked key and
/// only decrypted by each client's writer right before hitting the socket.
#[derive(Clone)]
pub struct Events {
    tx: broadcast::Sender<Arc<([u8; 24], Vec<u8>)>>,
    key: Arc<Locked<32>>,
}

pub struct EventSub {
    rx: broadcast::Receiver<Arc<([u8; 24], Vec<u8>)>>,
    key: Arc<Locked<32>>,
}

impl Events {
    pub fn new() -> Self {
        Self { tx: broadcast::channel(1024).0, key: Arc::new(Locked::random()) }
    }

    pub fn send(&self, ev: IpcEvent) {
        let json = Zeroizing::new(serde_json::to_vec(&ev).expect("serialize event"));
        if let Ok(sealed) = aead_encrypt(self.key.bytes(), &json, b"commx-ipc") {
            let _ = self.tx.send(Arc::new(sealed));
        }
    }

    pub fn subscribe(&self) -> EventSub {
        EventSub { rx: self.tx.subscribe(), key: self.key.clone() }
    }
}

impl EventSub {
    /// Next event as JSON bytes. `None` when the daemon is shutting down.
    pub async fn recv(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        loop {
            match self.rx.recv().await {
                Ok(s) => {
                    if let Ok(plain) = aead_decrypt(self.key.bytes(), &s.0, &s.1, b"commx-ipc") {
                        return Some(plain);
                    }
                }
                // This client fell behind and events were overwritten, maybe a
                // nuke among them: have it reload instead of guessing.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let json = serde_json::to_vec(&IpcEvent::Resync).expect("serialize event");
                    return Some(Zeroizing::new(json));
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

pub fn human_size(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

/// `90` → `1m30s`.
pub fn human_secs(n: u64) -> String {
    let parts = [(n / 86400, "d"), (n / 3600 % 24, "h"), (n / 60 % 60, "m"), (n % 60, "s")];
    let s: String = parts.iter().filter(|(n, _)| *n > 0).map(|(n, u)| format!("{n}{u}")).collect();
    if s.is_empty() {
        "0s".into()
    } else {
        s
    }
}

pub fn lock(s: &Shared) -> MutexGuard<'_, Daemon> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct AliasEntry {
    pub id: Arc<Identity>,
    pub ephemeral: bool,
}

/// Outbound frames queued per connection before the peer counts as dead.
pub const PEER_QUEUE: usize = 512;
/// File chunks queued per connection (~2 MiB).
pub const BULK_QUEUE: usize = 64;
/// Voice frames queued per connection (~320 ms); late ones are dropped.
pub const MEDIA_QUEUE: usize = 16;
/// Member message rate limit: sustained per second, and burst.
const SUBMIT_RATE: f64 = 5.0;
const SUBMIT_BURST: f64 = 20.0;
/// Same for joining and leaving calls.
const PRESENCE_RATE: f64 = 1.0;
const PRESENCE_BURST: f64 = 10.0;

/// A message on its way out. Shared, so sending one block to fifty members
/// doesn't copy it fifty times.
pub type Outgoing = Arc<WireMsg>;
/// Who to send something to, and the queue that leads there.
pub type Targets = Vec<([u8; 32], mpsc::Sender<Outgoing>)>;

/// Sending halves of a connection's three priority lanes.
pub struct Lanes {
    pub ctl: mpsc::Sender<Outgoing>,
    pub bulk: mpsc::Sender<Outgoing>,
    pub media: mpsc::Sender<Outgoing>,
}

/// One live connection. Dropping it closes the channel: the writer drains and
/// exits, and the dropped cancel sender stops the reader.
pub struct Peer {
    /// Tells this connection from an earlier one of the same member.
    pub conn: u64,
    tx: mpsc::Sender<Outgoing>,
    /// File chunks: awaited (backpressure) instead of try_send.
    bulk: mpsc::Sender<Outgoing>,
    /// Voice: try_send, and a full queue just drops the frame (it'd be late).
    media: mpsc::Sender<Outgoing>,
    pub last_seen: Instant,
    overflowed: AtomicBool,
    submits: Bucket,
    presence: Bucket,
    /// UDP fast path for voice (direct-TCP mode only).
    pub udp: Option<Box<UdpPath>>,
    _cancel: oneshot::Sender<()>,
}

impl Peer {
    pub fn new(lanes: Lanes, cancel: oneshot::Sender<()>, udp: Option<UdpPath>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let Lanes { ctl: tx, bulk, media } = lanes;
        Self {
            conn: NEXT.fetch_add(1, Ordering::Relaxed),
            tx,
            bulk,
            media,
            last_seen: Instant::now(),
            overflowed: AtomicBool::new(false),
            submits: Bucket::new(SUBMIT_RATE, SUBMIT_BURST),
            presence: Bucket::new(PRESENCE_RATE, PRESENCE_BURST),
            udp: udp.map(Box::new),
            _cancel: cancel,
        }
    }

    /// Stands in while there's no connection: whatever is sent goes nowhere.
    pub fn dead(last_seen: Instant) -> Self {
        let lane = || mpsc::channel(1).0;
        let lanes = Lanes { ctl: lane(), bulk: lane(), media: lane() };
        let mut p = Self::new(lanes, oneshot::channel().0, None);
        p.last_seen = last_seen;
        p
    }

    /// Never blocks. A peer that can't keep up is flagged and dropped on the
    /// next tick instead of growing memory without bound.
    pub fn send(&self, msg: impl Into<Outgoing>) {
        if self.tx.try_send(msg.into()).is_err() {
            self.overflowed.store(true, Ordering::Relaxed);
        }
    }

    /// Voice: UDP when that path is live, else the TCP media lane.
    pub fn send_media(&self, msg: Outgoing) {
        if self.udp.as_ref().is_some_and(|u| u.send_voice(&msg)) {
            return;
        }
        let _ = self.media.try_send(msg);
    }

    /// Voice path in use: "udp" when the fast path is live, else "tcp".
    pub fn link(&self) -> &'static str {
        match &self.udp {
            Some(u) if u.fresh() => "udp",
            _ => "tcp",
        }
    }

    pub fn bulk(&self) -> mpsc::Sender<Outgoing> {
        self.bulk.clone()
    }

    /// The control lane itself, to use after this peer is gone.
    pub fn sender(&self) -> mpsc::Sender<Outgoing> {
        self.tx.clone()
    }

    pub fn overflowed(&self) -> bool {
        self.overflowed.load(Ordering::Relaxed)
    }
}

/// Token bucket for what members may ask of the host.
struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    refilled: Instant,
}

impl Bucket {
    fn new(rate: f64, burst: f64) -> Self {
        Self { rate, burst, tokens: burst, refilled: Instant::now() }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.refilled).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + refill).min(self.burst);
        self.refilled = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub enum Role {
    Host { peers: HashMap<[u8; 32], Peer> },
    Member { host: Peer },
}

/// Which end of a connection a message came from.
#[derive(Clone, Copy, Debug)]
pub enum PeerKind {
    /// Seen by the host: a member, keyed by signing key.
    Member([u8; 32]),
    /// Seen by a member: the room host.
    Host,
}

/// How the browser client is served.
pub struct WebInfo {
    pub https: bool,
    /// Certificate SHA-256 when `https`.
    pub cert: Option<String>,
}

/// Milliseconds on a monotonic clock, for the submit tracker.
pub fn mono_ms(at: Instant) -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    at.saturating_duration_since(*START.get_or_init(Instant::now)).as_millis() as u64
}

pub struct Room {
    pub id: RoomId,
    pub cfg: RoomConfig,
    pub me: Arc<Identity>,
    pub host: MemberInfo,
    pub members: Vec<MemberInfo>,
    pub keys: HashMap<u32, RoomKey>,
    pub epoch: u32,
    pub chain: Chain,
    /// History, encrypted in RAM; dropped (key wiped) on nuke.
    pub lines: Timeline,
    pub role: Role,
    pub last_hb: Instant,
    /// Where invites point (host only).
    pub addr: String,
    /// This room's onion service, taken down on nuke (Tor mode, host only).
    pub onion: Option<String>,
    /// Goes into its invites: without it nobody can reach the onion service.
    pub onion_key: Option<Locked<32>>,
    /// Member, rooms that allow coming back: where the host is.
    pub dial: Option<(String, Option<Locked<32>>)>,
    /// Shared files; dropping an entry wipes its key and unlinks its blob.
    pub files: HashMap<[u8; 16], FileEntry>,
    pub next_file_no: u32,
    pub data_dir: PathBuf,
    /// At most one call per room; dropping it wipes the call key.
    pub call: Option<Call>,
    pub over_tor: bool,
    /// Reusable password invite, if the host made one.
    pub pw_invite: Option<PwInvite>,
    /// Test-only fault injection point ("wire" / "tick"); inert in release builds.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fault_armed: Option<&'static str>,
    /// Set once the room has moved to the radio link; IP is ignored from then on.
    pub radio: Option<commx_radio::Radio>,
    /// Member: own submissions waiting to come back from the host (OPEN-1).
    pub pending: PendingSubmits,
    /// Newest block each member had seen when they last wrote something.
    pub seen_by: HashMap<[u8; 32], u64>,
    /// Members whose safety number the user confirmed (this session only).
    pub verified: HashSet<[u8; 32]>,
    pub created: Instant,
    /// Host: when the room key last changed, and messages under it since.
    pub key_since: Instant,
    pub key_msgs: u32,
    /// Host: no more joins.
    pub locked: bool,
    /// Host: joiners wait until the user lets them in.
    pub approve: bool,
    pub waiting: HashMap<String, Waiting>,
    pub banned: HashSet<[u8; 32]>,
    /// Host, rooms that allow coming back: recent blocks (ciphertext) for
    /// members who missed them, and members whose connection broke.
    pub backlog: VecDeque<Block>,
    pub away: HashMap<[u8; 32], Instant>,
    /// Member: the connection broke at this time and we're trying to return.
    pub lost: Option<Instant>,
    /// Ends the room's own listener (Tor mode) when the room is dropped.
    pub listener: Option<oneshot::Sender<()>>,
    /// Hostile-member tests resend it.
    #[cfg(debug_assertions)]
    pub last_submit: Option<Payload>,
    /// The last notice and when, to not repeat it.
    last_notice: Option<(String, Instant)>,
}

/// What a new `Room` can't default.
pub struct RoomBase {
    pub cfg: RoomConfig,
    pub me: Arc<Identity>,
    pub host: MemberInfo,
    pub members: Vec<MemberInfo>,
    pub key: RoomKey,
    pub epoch: u32,
    pub chain: Chain,
    pub role: Role,
    pub addr: String,
}

/// Same notice again within this time: not repeated.
const NOTICE_REPEAT: Duration = Duration::from_secs(10);
/// The host changes the room key this often while people talk, so a key taken
/// from memory opens an hour of recorded messages, not the room's whole life.
pub const KEY_MAX_AGE: Duration = Duration::from_secs(60 * 60);
pub const KEY_MAX_MSGS: u32 = 1000;
/// Blocks kept for members who come back.
const BACKLOG: usize = 256;

/// Work the connection task does after releasing the lock.
#[derive(Default)]
pub struct Followup {
    /// The file a chunk belongs to.
    pub file_id: Option<[u8; 16]>,
    /// The chunk, to relay to these members, awaited (backpressure).
    pub chunk: Option<Outgoing>,
    pub forward: Vec<([u8; 32], mpsc::Sender<Outgoing>)>,
    /// The same chunk on its way to our own disk.
    pub store: Option<StoreJob>,
}

impl Room {
    pub fn new(d: &Daemon, b: RoomBase) -> Self {
        let now = Instant::now();
        Self {
            id: b.chain.room_id,
            cfg: b.cfg,
            me: b.me,
            host: b.host,
            members: b.members,
            keys: HashMap::from([(b.epoch, b.key)]),
            epoch: b.epoch,
            chain: b.chain,
            lines: Timeline::default(),
            role: b.role,
            last_hb: now,
            addr: b.addr,
            onion: None,
            onion_key: None,
            dial: None,
            files: HashMap::new(),
            next_file_no: 0,
            data_dir: d.data_dir.clone(),
            call: None,
            over_tor: d.net.is_tor(),
            pw_invite: None,
            fault_armed: None,
            radio: None,
            pending: PendingSubmits::default(),
            seen_by: HashMap::new(),
            verified: HashSet::new(),
            created: now,
            key_since: now,
            key_msgs: 0,
            locked: false,
            approve: false,
            waiting: HashMap::new(),
            banned: HashSet::new(),
            backlog: VecDeque::new(),
            away: HashMap::new(),
            lost: None,
            listener: None,
            #[cfg(debug_assertions)]
            last_submit: None,
            last_notice: None,
        }
    }

    pub fn is_host(&self) -> bool {
        matches!(self.role, Role::Host { .. })
    }

    pub fn summary(&self) -> RoomSummary {
        RoomSummary {
            room_id: room_id_hex(&self.id),
            name: self.cfg.name.clone(),
            kill_mode: self.cfg.kill_mode,
            grace_secs: self.cfg.grace_secs,
            is_dm: self.cfg.is_dm,
            is_host: self.is_host(),
            alias: self.me.name.clone(),
            host_fp: self.host.id.fingerprint(),
            members: self.members.iter().map(|m| m.name.clone()).collect(),
            link: match &self.role {
                _ if self.radio.is_some() => "radio".into(),
                _ if self.lost.is_some() => "reconnecting".into(),
                _ if self.over_tor => "tor".into(),
                Role::Member { host } => host.link().to_string(),
                Role::Host { peers } => {
                    let up = peers.values().filter(|p| p.link() == "udp").count();
                    format!("udp {up}/{}", peers.len())
                }
            },
            announce_only: self.cfg.announce_only,
            ttl_secs: self.cfg.ttl_secs,
            locked: self.locked,
            airtime_left: self.radio.as_ref().map(|r| r.airtime_left()),
            send_wait_secs: self
                .radio
                .as_ref()
                .map(|r| r.send_wait_ms(crate::radio::unix_ms()).div_ceil(1000)),
        }
    }

    pub fn name_of(&self, pk: &[u8; 32]) -> Option<String> {
        self.members.iter().find(|m| &m.id.sign_pk == pk).map(|m| m.name.clone())
    }

    pub(crate) fn push(&mut self, ev: &Events, line: ChatLine) {
        self.lines.push(&line);
        ev.send(IpcEvent::Line { room_id: room_id_hex(&self.id), line });
    }

    pub fn system(&mut self, ev: &Events, text: impl Into<String>) {
        let text = text.into();
        let now = Instant::now();
        // Someone toggling the same thing over and over is one notice.
        if let Some((last, at)) = &self.last_notice {
            if *last == text && now.duration_since(*at) < NOTICE_REPEAT {
                return;
            }
        }
        self.push(ev, ChatLine::system(text.clone()));
        self.last_notice = Some((text, now));
    }

    /// Send to every connection of this room (host: all members; member: host).
    pub fn send_all(&self, msg: impl Into<Outgoing>) {
        let msg = msg.into();
        match &self.role {
            Role::Host { peers } => peers.values().for_each(|p| p.send(msg.clone())),
            Role::Member { host } => host.send(msg),
        }
    }

    pub fn touch(&mut self, kind: PeerKind) {
        match (&mut self.role, kind) {
            (Role::Host { peers }, PeerKind::Member(pk)) => {
                if let Some(p) = peers.get_mut(&pk) {
                    p.last_seen = Instant::now();
                }
            }
            (Role::Member { host }, PeerKind::Host) => host.last_seen = Instant::now(),
            _ => {}
        }
    }

    /// Host: rate-limit a member's submissions.
    pub fn allow_submit(&mut self, pk: &[u8; 32]) -> bool {
        match &mut self.role {
            Role::Host { peers } => peers.get_mut(pk).is_some_and(|p| p.submits.take()),
            Role::Member { .. } => false,
        }
    }

    pub fn allow_presence(&mut self, pk: &[u8; 32]) -> bool {
        match &mut self.role {
            Role::Host { peers } => peers.get_mut(pk).is_some_and(|p| p.presence.take()),
            Role::Member { .. } => false,
        }
    }

    /// One line about the rules of this room.
    pub fn describe(&self, what: &str) -> String {
        let c = &self.cfg;
        let mut s =
            format!("{what} · kill switch: {} · grace {}s", c.kill_mode.label(), c.grace_secs);
        if c.resume {
            s.push_str(" · may reconnect");
        }
        if c.announce_only {
            s.push_str(" · only the host writes");
        }
        if let Some(t) = c.ttl_secs {
            s.push_str(&format!(" · messages vanish after {}", human_secs(t as u64)));
        }
        if let Some(t) = c.max_age_secs {
            s.push_str(&format!(" · room ends after {}", human_secs(t)));
        }
        s
    }

    fn set_key(&mut self, epoch: u32, key: RoomKey) {
        self.keys.insert(epoch, key);
        self.epoch = epoch;
        self.key_since = Instant::now();
        self.key_msgs = 0;
        // Keep the previous epoch for in-flight messages; drop the rest.
        self.keys.retain(|e, _| e.saturating_add(1) >= epoch);
    }

    /// Interpret a block that's already part of the chain.
    fn apply_block(&mut self, ev: &Events, block: &Block) -> Result<()> {
        let p = &block.payload;
        let mine = p.author == self.me.public().sign_pk;
        if mine {
            self.pending.confirm(&p.author_sig);
        }
        let from_host = p.author == self.host.id.sign_pk;
        self.seen_by.insert(p.author, p.seen_seq);
        match &p.body {
            Body::Msg { .. } => self.apply_msg(ev, block, mine)?,
            Body::KeyRotate { new_epoch, sealed } => {
                if !from_host {
                    bail!("key rotation not from host");
                }
                if !mine {
                    let me_pk = self.me.public().sign_pk;
                    let (_, s) = sealed
                        .iter()
                        .find(|(pk, _)| *pk == me_pk)
                        .ok_or_else(|| anyhow!("excluded from key rotation"))?;
                    let ctx = room_key_ctx(&self.id, *new_epoch);
                    let key = RoomKey::from_bytes(&open_sealed(&self.me, s, &ctx)?)?;
                    self.set_key(*new_epoch, key);
                }
                self.system(ev, format!("room key rotated (epoch {new_epoch})"));
            }
            Body::Join { member } => {
                if !from_host {
                    bail!("join not from host");
                }
                // The host picked this string; it ends up on screen.
                let member = MemberInfo { name: clean(&member.name), id: member.id };
                if !self.members.iter().any(|m| m.id == member.id) {
                    self.members.push(member.clone());
                }
                self.system(ev, format!("{} joined [{}]", member.name, member.id.fingerprint()));
                ev.send(IpcEvent::Room { room: self.summary() });
            }
            Body::File { file_id, nonce, ct } => {
                let from =
                    self.name_of(&p.author).ok_or_else(|| anyhow!("file from non-member"))?;
                let meta = self.open_file_meta(p, file_id, nonce, ct)?;
                if self.files.contains_key(file_id) {
                    bail!("duplicate file id");
                }
                self.next_file_no = self.next_file_no.saturating_add(1);
                let no = self.next_file_no;
                let entry = if mine {
                    FileEntry::outgoing(no, *file_id, p.author, from.clone(), &meta)
                } else {
                    let quota = self.file_quota(&p.author);
                    FileEntry::incoming(
                        no,
                        *file_id,
                        p.author,
                        from.clone(),
                        &meta,
                        &self.data_dir,
                        quota,
                    )
                };
                let note = match &entry.state {
                    FileState::Failed(why) => format!(" — not receiving it: {why}"),
                    _ => String::new(),
                };
                let size = human_size(meta.size);
                let name = entry.name.clone();
                self.files.insert(*file_id, entry);
                self.system(ev, format!("📎 {from} is sharing #{no} '{name}' ({size}){note}"));
            }
            Body::Call { call_id, nonce, ct } => self.apply_call(ev, p, call_id, nonce, ct)?,
            Body::Leave { sign_pk } => {
                if !from_host {
                    bail!("leave not from host");
                }
                let name = self.name_of(sign_pk).unwrap_or_else(|| "?".into());
                self.members.retain(|m| &m.id.sign_pk != sign_pk);
                self.seen_by.remove(sign_pk);
                self.verified.remove(sign_pk);
                self.system(ev, format!("{name} dropped"));
                ev.send(IpcEvent::Room { room: self.summary() });
            }
        }
        Ok(())
    }

    /// Host: sequence a payload, fan it out, show it locally.
    pub fn publish(&mut self, ev: &Events, payload: Payload) -> Result<()> {
        // Every payload type has its own, much smaller limit; this is the
        // backstop. A block that doesn't fit a frame can't reach anyone.
        let len = postcard::to_allocvec(&payload)?.len();
        if len + 256 > commx_core::wire::MAX_PLAIN {
            bail!("too large to sequence");
        }
        let block = self.chain.append(&self.me, payload);
        if self.cfg.resume {
            self.backlog.push_back(block.clone());
            if self.backlog.len() > BACKLOG {
                self.backlog.pop_front();
            }
        }
        self.send_all(WireMsg::Block(block.clone()));
        self.key_msgs = self.key_msgs.saturating_add(1);
        self.apply_block(ev, &block)
    }

    pub fn host_body(&mut self, ev: &Events, body: Body) -> Result<()> {
        let payload = Payload::new(&self.me, &self.chain, self.epoch, body);
        self.publish(ev, payload)
    }

    /// Host: new room key for whoever is still here.
    pub fn rotate_key(&mut self, ev: &Events) -> Result<()> {
        let key = RoomKey::generate();
        let new_epoch = self.epoch.checked_add(1).ok_or_else(|| anyhow!("key epochs exhausted"))?;
        let me_pk = self.me.public().sign_pk;
        let ctx = room_key_ctx(&self.id, new_epoch);
        let sealed = self
            .members
            .iter()
            .filter(|m| m.id.sign_pk != me_pk)
            .map(|m| Ok((m.id.sign_pk, seal_to(&m.id.dh_pk, key.as_bytes(), &ctx)?)))
            .collect::<Result<Vec<_>>>()?;
        self.host_body(ev, Body::KeyRotate { new_epoch, sealed })?;
        self.set_key(new_epoch, key);
        Ok(())
    }

    /// Host: a member asked us to sequence their message. Refuses anything an
    /// honest client wouldn't send and anything members couldn't check or
    /// decrypt, so one bad member can't trip everyone's integrity check. The
    /// reason goes back to the author.
    pub fn host_submit(
        &mut self,
        ev: &Events,
        from: [u8; 32],
        payload: Payload,
    ) -> std::result::Result<(), &'static str> {
        const BAD: &str = "the host couldn't verify it";
        if payload.author != from || self.chain.check_payload(&payload).is_err() {
            return Err(BAD);
        }
        if !payload.body.within_limits() {
            return Err("too large");
        }
        if self.cfg.announce_only {
            return Err("only the host can write here");
        }
        match &payload.body {
            Body::Msg { .. } => self.check_msg(&payload)?,
            Body::File { file_id, nonce, ct } => {
                if self.files.contains_key(file_id)
                    || self.open_file_meta(&payload, file_id, nonce, ct).is_err()
                {
                    return Err(BAD);
                }
            }
            Body::Call { call_id, nonce, ct } => {
                // Replacing a running call would kick everyone out of it.
                if self.call.is_some() {
                    return Err("a call is already running here");
                }
                if self.open_call_meta(&payload, call_id, nonce, ct).is_err() {
                    return Err(BAD);
                }
            }
            _ => return Err(BAD),
        }
        self.publish(ev, payload).map_err(|_| BAD)
    }

    /// Bytes `author` may still store here.
    fn file_quota(&self, author: &[u8; 32]) -> u64 {
        use crate::files::{MAX_AUTHOR_BYTES, MAX_ROOM_BYTES};
        let held = |f: &mut dyn Iterator<Item = &FileEntry>| f.map(FileEntry::held).sum::<u64>();
        let room = held(&mut self.files.values());
        let theirs = held(&mut self.files.values().filter(|f| f.author == *author));
        MAX_ROOM_BYTES.saturating_sub(room).min(MAX_AUTHOR_BYTES.saturating_sub(theirs))
    }

    fn open_file_meta(
        &self,
        p: &Payload,
        file_id: &[u8; 16],
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<FileMeta> {
        let key =
            self.keys.get(&p.epoch).ok_or_else(|| anyhow!("unknown key epoch {}", p.epoch))?;
        let plain =
            key.decrypt(nonce, ct, &file_meta_aad(&self.id, p.epoch, &p.author, file_id))?;
        let mut meta: FileMeta = postcard::from_bytes(&plain)?;
        if !meta.is_consistent() {
            bail!("bad file metadata");
        }
        // Trust boundary: the name is chosen by a peer and later joined onto
        // a local directory by /save. One safe component, nothing else.
        meta.name = safe_file_name(&meta.name);
        Ok(meta)
    }

    /// Announce a file through the chain. Returns where its chunks must go,
    /// and for a member the signature to watch for in `pending`: the file only
    /// exists once the host's block brings it back.
    pub fn announce_file(
        &mut self,
        ev: &Events,
        file_id: [u8; 16],
        meta: &FileMeta,
    ) -> Result<(Targets, Option<Vec<u8>>)> {
        if self.radio.is_some() {
            bail!("radio rooms carry text only");
        }
        self.can_write()?;
        let key = self.keys.get(&self.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let me_pk = self.me.public().sign_pk;
        let plain = Zeroizing::new(postcard::to_allocvec(meta)?);
        let (nonce, ct) =
            key.encrypt(&plain, &file_meta_aad(&self.id, self.epoch, &me_pk, &file_id))?;
        let payload =
            Payload::new(&self.me, &self.chain, self.epoch, Body::File { file_id, nonce, ct });
        match &self.role {
            Role::Host { peers } => {
                let targets = peers.iter().map(|(pk, p)| (*pk, p.bulk())).collect();
                self.publish(ev, payload)?;
                Ok((targets, None))
            }
            Role::Member { host } => {
                let target = (self.host.id.sign_pk, host.bulk());
                let sig = payload.author_sig.clone();
                self.submit(Kind::File, payload);
                Ok((vec![target], Some(sig)))
            }
        }
    }

    /// A file chunk arrived on one of this room's connections.
    pub fn on_chunk(&mut self, ev: &Events, kind: PeerKind, msg: WireMsg) -> Followup {
        let mut out = Followup::default();
        let WireMsg::FileChunk { file_id, idx, nonce, ct, .. } = &msg else { return out };
        let file_id = *file_id;
        let Some(entry) = self.files.get_mut(&file_id) else { return out };
        // Only the announcer may supply chunks; the host only relays.
        let allowed = match kind {
            PeerKind::Member(pk) => entry.author == pk,
            PeerKind::Host => entry.author != self.me.public().sign_pk,
        };
        if !allowed {
            return out;
        }
        let was_ok = !matches!(entry.state, FileState::Failed(_));
        match entry.accept_chunk(*idx, nonce, ct) {
            Chunk::Accepted(job) => {
                out.file_id = Some(file_id);
                out.store = job;
            }
            // Not relayed either: a member can't use us to multiply junk.
            Chunk::Rejected => {
                if let (true, FileState::Failed(why)) = (was_ok, &entry.state) {
                    let line = format!("📎 #{} '{}' failed: {why}", entry.no, entry.name);
                    self.system(ev, line);
                }
                return out;
            }
        }
        if let (Role::Host { peers }, PeerKind::Member(author)) = (&self.role, kind) {
            out.forward = peers
                .iter()
                .filter(|(pk, _)| **pk != author && !entry.skip.contains(*pk))
                .map(|(pk, p)| (*pk, p.bulk()))
                .collect();
            out.chunk = Some(Arc::new(msg));
        }
        out
    }

    /// Host: this member can't keep up with a file; stop sending it to them so
    /// the sender and everyone else aren't held up.
    pub fn skip_file(&mut self, ev: &Events, file_id: [u8; 16], pk: [u8; 32]) {
        let name = self.name_of(&pk).unwrap_or_else(|| "?".into());
        let Some(f) = self.files.get_mut(&file_id) else { return };
        if f.skip.insert(pk) {
            let line = format!("📎 {name} is too slow for #{}; they won't get it", f.no);
            self.system(ev, line);
        }
    }

    /// A chunk reached the disk (or didn't).
    pub fn chunk_stored(
        &mut self,
        ev: &Events,
        file_id: [u8; 16],
        res: Result<()>,
    ) -> Option<BlobReader> {
        let f = self.files.get_mut(&file_id)?;
        let reader = f.chunk_stored(res);
        if let (None, FileState::Failed(why)) = (&reader, &f.state) {
            let line = format!("📎 #{} '{}' failed: {why}", f.no, f.name);
            self.system(ev, line);
        }
        reader
    }

    pub fn cancel_file(&mut self, ev: &Events, no: u32) -> Result<()> {
        let f =
            self.files.values_mut().find(|f| f.no == no).ok_or_else(|| anyhow!("no file #{no}"))?;
        if matches!(f.state, FileState::Sent | FileState::Failed(_)) {
            bail!("file #{no} is already {}", f.info().state);
        }
        f.fail("cancelled");
        let line = format!("📎 #{no} '{}' cancelled", f.name);
        self.system(ev, line);
        Ok(())
    }

    pub fn file_list(&self) -> Vec<FileInfo> {
        let mut v: Vec<FileInfo> = self.files.values().map(FileEntry::info).collect();
        v.sort_by_key(|f| f.no);
        v
    }

    /// Member: a block from the host. Any error means nuke.
    pub fn member_block(&mut self, ev: &Events, block: &Block) -> Result<()> {
        self.chain.verify_append(block)?;
        self.apply_block(ev, block)
    }

    /// Member: hand a payload to the host and watch for it to come back.
    pub(crate) fn submit(&mut self, kind: Kind, payload: Payload) {
        let Role::Member { host } = &self.role else {
            return;
        };
        #[cfg(debug_assertions)]
        {
            self.last_submit = Some(payload.clone());
        }
        self.pending.track(&payload.author_sig, kind, mono_ms(Instant::now()));
        host.send(WireMsg::Submit(payload));
    }
}

pub struct Daemon {
    pub data_dir: PathBuf,
    /// Bumped by every "nuke everything": a join still in flight is part of
    /// everything.
    pub nukes: u64,
    pub net: Arc<Transport>,
    pub aliases: Vec<AliasEntry>,
    pub active: Option<usize>,
    pub rooms: HashMap<RoomId, Room>,
    pub invites: HashMap<[u8; 16], PendingInvite>,
    /// UDP path id → which connection it belongs to.
    pub udp_index: HashMap<[u8; 8], (RoomId, PeerKind)>,
    /// Set in direct-TCP mode once the UDP socket is up.
    pub udp_out: Option<Outbox>,
    /// Browser client enabled (`--web`): invites also get a web link.
    pub web: Option<WebInfo>,
    /// What inbound connections need: the browser client's files, and the
    /// limit on strangers.
    pub web_files: Arc<Option<crate::web::WebServe>>,
    pub door: cxn::door::Door,
    /// Radio link (`--radio`), for rooms moved off IP.
    pub radio: Option<crate::radio::RadioHw>,
    /// Rooms whose host connection broke, for the reconnect task.
    pub lost_tx: mpsc::UnboundedSender<RoomId>,
    /// Test-only fault injection ("tick-task"); inert in release builds.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fault: Option<String>,
    pub events: Events,
    pub power: Power,
    pub sleep: SleepWatch,
}

impl Daemon {
    pub fn new(
        data_dir: PathBuf,
        net: Arc<Transport>,
        keep_awake: bool,
        lost_tx: mpsc::UnboundedSender<RoomId>,
    ) -> Self {
        Self {
            data_dir,
            nukes: 0,
            net,
            aliases: Vec::new(),
            active: None,
            rooms: HashMap::new(),
            invites: HashMap::new(),
            udp_index: HashMap::new(),
            udp_out: None,
            web: None,
            web_files: Arc::new(None),
            door: Default::default(),
            radio: None,
            lost_tx,
            fault: None,
            events: Events::new(),
            power: Power::new(keep_awake),
            sleep: SleepWatch::default(),
        }
    }

    pub fn emit(&self, ev: IpcEvent) {
        self.events.send(ev);
    }

    pub fn active_identity(&self) -> Result<Arc<Identity>> {
        self.active
            .and_then(|i| self.aliases.get(i))
            .map(|a| a.id.clone())
            .ok_or_else(|| anyhow!("no active alias: /alias new <name> or /unlock"))
    }

    /// By name, or by the start of the fingerprint when names repeat.
    pub fn find_alias(&self, who: &str) -> Result<usize> {
        let hits = |f: &dyn Fn(&Identity) -> bool| -> Vec<usize> {
            (0..self.aliases.len()).filter(|i| f(&self.aliases[*i].id)).collect()
        };
        let named = hits(&|id| id.name == who);
        let found = if named.is_empty() && who.len() >= 4 {
            hits(&|id| id.fingerprint().starts_with(&who.to_lowercase()))
        } else {
            named
        };
        match found[..] {
            [i] => Ok(i),
            [] => bail!("no alias '{who}'"),
            _ => bail!("several aliases are called '{who}'; use the start of the fingerprint"),
        }
    }

    pub fn alias_list(&self) -> IpcEvent {
        IpcEvent::Aliases {
            list: self
                .aliases
                .iter()
                .enumerate()
                .map(|(i, a)| AliasInfo {
                    name: a.id.name.clone(),
                    fingerprint: a.id.fingerprint(),
                    ephemeral: a.ephemeral,
                    active: self.active == Some(i),
                })
                .collect(),
        }
    }

    pub fn add_alias(&mut self, id: Identity, ephemeral: bool) -> bool {
        if self.aliases.iter().any(|a| a.id.public() == id.public()) {
            return false;
        }
        self.aliases.push(AliasEntry { id: Arc::new(id), ephemeral });
        if self.active.is_none() {
            self.active = Some(self.aliases.len() - 1);
        }
        true
    }

    pub fn status(&mut self) -> IpcEvent {
        let id = self.active_identity().ok();
        IpcEvent::Status {
            alias: id.as_ref().map(|i| i.name.clone()),
            fingerprint: id.as_ref().map(|i| i.fingerprint()),
            listen: self.net.label(),
            power: self.power.label(),
            rooms: self.rooms.values().map(Room::summary).collect(),
        }
    }

    pub fn refresh_power(&mut self) {
        let active = !self.rooms.is_empty();
        self.power.set_active(active);
    }

    /// `addr` comes from [`Transport::room_endpoint`]; the caller adds the onion.
    pub fn create_room(
        &mut self,
        name: &str,
        kill_mode: KillMode,
        grace_secs: u64,
        dm: bool,
        opts: &RoomOpts,
        addr: String,
    ) -> Result<RoomId> {
        let me = self.active_identity()?;
        let name = name.trim();
        if !valid_name(name, 48) {
            bail!("room name must be 1-48 printable chars");
        }
        if grace_secs > MAX_GRACE_SECS {
            bail!("grace can be at most {MAX_GRACE_SECS} seconds");
        }
        if opts.ttl_secs == Some(0) || opts.max_age_secs == Some(0) {
            bail!("timers must be at least a second");
        }
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut id);
        let host = MemberInfo { name: me.name.clone(), id: me.public() };
        let cfg = RoomConfig {
            name: name.to_string(),
            kill_mode: if dm { KillMode::AnyMember } else { kill_mode },
            grace_secs: grace_secs.max(MIN_GRACE_SECS),
            is_dm: dm,
            announce_only: opts.announce_only,
            ttl_secs: opts.ttl_secs,
            max_age_secs: opts.max_age_secs,
            resume: opts.resume,
        };
        let base = RoomBase {
            chain: Chain::genesis(id, host.id.sign_pk, &cfg),
            cfg,
            me,
            members: vec![host.clone()],
            host,
            key: RoomKey::generate(),
            epoch: 0,
            role: Role::Host { peers: HashMap::new() },
            addr,
        };
        let mut room = Room::new(self, base);
        room.approve = opts.approve;
        let ev = self.events.clone();
        let line = room.describe(if dm { "DM created" } else { "room created" });
        room.system(&ev, line);
        self.emit(IpcEvent::Room { room: room.summary() });
        self.rooms.insert(id, room);
        self.refresh_power();
        Ok(id)
    }
}
