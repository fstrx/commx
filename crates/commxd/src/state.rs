//! Daemon state: aliases, and what's said in each room. The rooms' networks
//! (members, keys, links, the kill switch) are `cxn`'s; this is what commx
//! puts on top. Everything here lives in RAM only. Locked with a std mutex
//! and never held across an await.

use anyhow::{anyhow, bail, Result};
use commx_core::chain::{Block, Body, Payload};
use commx_core::crypto::{aead_decrypt, aead_encrypt};
use commx_core::identity::Identity;
use commx_core::ipc::{AliasInfo, ChatLine, IpcEvent, RoomOpts, RoomSummary};
use commx_core::pending;
use commx_core::room::{KillMode, RoomConfig};
use commx_core::secmem::Locked;
use commx_core::text::human_secs;
use commx_core::timeline::Timeline;
use commx_core::wire::WireMsg;
use commx_core::{room_id_hex, RoomId};
use cxn::engine::supervise::contain;
use cxn::engine::transport::{Stream, Transport};
use cxn::engine::{App, Event, Network, Node, PeerKind};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::call::Call;
use crate::files::FileEntry;
use crate::power::Power;
use crate::transfer::Incoming;

pub use cxn::engine::lock;
pub type Shared = cxn::engine::Shared<Daemon>;

/// What one client still has to be told, in order: answers to it, and what
/// happened meanwhile. Both are queued while the daemon is locked, so a
/// client that applies them one by one always ends up with what's true. Kept
/// sealed until they're written to the socket.
#[derive(Default)]
struct Queue {
    items: VecDeque<Queued>,
    /// How many of them are events.
    events: usize,
    closed: bool,
}

struct Queued {
    sealed: Arc<([u8; 24], Vec<u8>)>,
    event: bool,
}

/// Events one client may have waiting.
const MAX_WAITING: usize = 1024;

/// One client's queue. Anyone may hold on to it to answer later.
pub struct Client {
    queue: Mutex<Queue>,
    ready: Notify,
    key: Arc<Locked<32>>,
}

/// The clients, and the key their queues are sealed with.
pub struct Events {
    clients: Mutex<Vec<Weak<Client>>>,
    key: Arc<Locked<32>>,
}

fn seal(key: &Locked<32>, ev: &IpcEvent) -> Arc<([u8; 24], Vec<u8>)> {
    let json = Zeroizing::new(serde_json::to_vec(ev).expect("serialize event"));
    Arc::new(aead_encrypt(key.bytes(), &json, b"commx-ipc").expect("seal event"))
}

impl Events {
    pub fn new() -> Self {
        Self { clients: Mutex::default(), key: Arc::new(Locked::random()) }
    }

    /// Tell every client.
    pub fn send(&self, ev: IpcEvent) {
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        clients.retain(|c| c.strong_count() > 0);
        if clients.is_empty() {
            return;
        }
        let sealed = seal(&self.key, &ev);
        for c in clients.iter().filter_map(Weak::upgrade) {
            c.put(Queued { sealed: sealed.clone(), event: true });
        }
    }

    /// A new client. It hears what happens from now on.
    pub fn subscribe(&self) -> Arc<Client> {
        let client = Arc::new(Client {
            queue: Mutex::default(),
            ready: Notify::new(),
            key: self.key.clone(),
        });
        let mut clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        clients.push(Arc::downgrade(&client));
        client
    }
}

impl Client {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Answer this client. To keep the order, do it before letting go of the
    /// daemon's lock if the answer says how things are.
    pub fn send(&self, ev: IpcEvent) {
        self.put(Queued { sealed: seal(&self.key, &ev), event: false });
    }

    fn put(&self, item: Queued) {
        let mut q = self.queue();
        if q.closed {
            return;
        }
        if item.event && q.events >= MAX_WAITING {
            // It fell behind. Instead of an endless queue: forget the events,
            // maybe a nuke among them, and have it reload.
            q.items.retain(|i| !i.event);
            let sealed = seal(&self.key, &IpcEvent::Resync);
            q.items.push_back(Queued { sealed, event: true });
            q.events = 1;
        }
        q.events += item.event as usize;
        q.items.push_back(item);
        drop(q);
        self.ready.notify_one();
    }

    /// What to write next, as JSON. For one reader.
    pub async fn next(&self) -> Zeroizing<Vec<u8>> {
        loop {
            let item = {
                let mut q = self.queue();
                let item = q.items.pop_front();
                q.events -= item.as_ref().is_some_and(|i| i.event) as usize;
                item
            };
            match item {
                Some(i) => {
                    let (nonce, ct) = &*i.sealed;
                    if let Ok(json) = aead_decrypt(self.key.bytes(), nonce, ct, b"commx-ipc") {
                        return json;
                    }
                }
                None => self.ready.notified().await,
            }
        }
    }

    /// It's gone: nobody will read the rest.
    pub fn close(&self) {
        let mut q = self.queue();
        *q = Queue { closed: true, ..Default::default() };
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

pub struct AliasEntry {
    pub id: Arc<Identity>,
    pub ephemeral: bool,
}

/// How the browser client is served.
pub struct WebInfo {
    pub https: bool,
    /// Certificate SHA-256 when `https`.
    pub cert: Option<String>,
}

/// What's said in one room. Dropped, and with it every key and line, when the
/// room's network ends.
#[derive(Default)]
pub struct Chat {
    /// History, encrypted in RAM.
    pub lines: Timeline,
    /// Shared files; dropping an entry wipes its key and unlinks its blob.
    pub files: HashMap<[u8; 16], FileEntry>,
    pub next_file_no: u32,
    /// At most one call per room; dropping it wipes the call key.
    pub call: Option<Call>,
    /// Set once the room has moved to the radio link.
    pub radio: Option<commx_radio::Radio>,
    /// Members whose safety number the user confirmed (this session only).
    pub verified: HashSet<[u8; 32]>,
    /// The last notice and when, to not repeat it.
    last_notice: Option<(String, Instant)>,
}

/// A room, to work on: its network, and what's said in it.
pub struct Room<'a> {
    pub net: &'a mut Network,
    pub chat: &'a mut Chat,
    pub ev: &'a Events,
    pub data_dir: &'a Path,
}

/// Same notice again within this time: not repeated.
const NOTICE_REPEAT: Duration = Duration::from_secs(10);

fn summary(net: &Network, chat: &Chat) -> RoomSummary {
    let cfg = net.config();
    let radio = chat.radio.as_ref();
    RoomSummary {
        room_id: room_id_hex(&net.id()),
        name: cfg.name.clone(),
        kill_mode: cfg.kill_mode,
        grace_secs: cfg.grace_secs,
        is_dm: cfg.is_dm,
        is_host: net.is_host(),
        alias: net.me().name.clone(),
        host_fp: net.host().id.fingerprint(),
        members: net.members().iter().map(|m| m.name.clone()).collect(),
        link: if radio.is_some() { "radio".into() } else { net.link() },
        announce_only: cfg.announce_only,
        ttl_secs: cfg.ttl_secs,
        locked: net.is_locked(),
        airtime_left: radio.map(|r| r.airtime_left()),
        send_wait_secs: radio.map(|r| r.send_wait_ms(crate::radio::unix_ms()).div_ceil(1000)),
        call: chat.call.as_ref().map(|c| c.info(net)),
    }
}

pub fn who_is(net: &Network, pk: &[u8; 32]) -> String {
    net.name_of(pk).unwrap_or_else(|| "?".into())
}

impl Room<'_> {
    pub fn emit(&self) {
        self.ev.send(IpcEvent::Room { room: summary(self.net, self.chat) });
    }

    pub fn push(&mut self, line: ChatLine) {
        self.chat.lines.push(&line);
        self.ev.send(IpcEvent::Line { room_id: room_id_hex(&self.net.id()), line });
    }

    pub fn system(&mut self, text: impl Into<String>) {
        let text = text.into();
        let now = Instant::now();
        // Someone toggling the same thing over and over is one notice.
        if let Some((last, at)) = &self.chat.last_notice {
            if *last == text && now.duration_since(*at) < NOTICE_REPEAT {
                return;
            }
        }
        self.push(ChatLine::system(text.clone()));
        self.chat.last_notice = Some((text, now));
    }

    /// `name_of`, for display.
    pub fn who_is(&self, pk: &[u8; 32]) -> String {
        who_is(self.net, pk)
    }

    /// One line about the rules of this room.
    pub fn describe(&self, what: &str) -> String {
        let c = self.net.config();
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

    /// Something happened on this room's network. An error means the host let
    /// something into the log that no honest host would.
    fn on_event(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Submitted(s) => match self.check(s.payload()) {
                Ok(()) => self.net.accept(s),
                Err(why) => self.net.refuse(s, why),
            },
            Event::Block { block, author, mine } => self.apply_block(&block, author, mine)?,
            Event::Refused { kind, reason } => {
                self.system(format!("⚠ your {} wasn't accepted: {reason}", kind.as_str()))
            }
            Event::Overdue(kind) => self.system(pending::warning(kind)),

            Event::Joined(m) => {
                self.system(format!("{} joined [{}]", m.name, m.id.fingerprint()));
                self.emit();
            }
            Event::Left { pk, name } => {
                self.chat.verified.remove(&pk);
                self.system(format!("{name} dropped"));
                self.emit();
            }
            Event::Linked(pk) => self.hand_over_call(&pk),
            Event::Unlinked(pk) => self.call_member_gone(pk),
            Event::Away { pk, name } => {
                self.call_member_gone(pk);
                let grace = self.net.config().grace_secs;
                self.system(format!("{name} lost the connection; waiting up to {grace}s"));
                self.emit();
            }
            Event::Back { pk, name } => {
                self.hand_over_call(&pk);
                self.system(format!("{name} is back"));
            }
            Event::Lost => {
                // The host takes us out of the call; it tells us about it
                // again when we're back.
                if self.chat.call.take().is_some() {
                    self.emit_call();
                }
                let grace = self.net.config().grace_secs;
                self.system(format!("connection lost; trying for up to {grace}s to get back"));
                self.emit();
            }
            Event::Reconnected => {
                self.system("back in the room");
                self.emit();
            }
            Event::KeyChanged { epoch } => self.system(format!("room key rotated (epoch {epoch})")),

            Event::ListsDiffer { name, .. } => self.system(format!(
                "⚠ {name} was told something else about who is in this room; the host may be lying"
            )),

            Event::WrongPassword { paused: None } => {
                self.system("⚠ someone tried the password invite with a wrong password")
            }
            Event::WrongPassword { paused: Some(cxn::engine::Paused::Them) } => {
                self.system(format!(
                "⚠ wrong invite password ({} in 10 min from one address): password invite paused \
                 for that address",
                cxn::engine::PW_MAX_FAILS
            ))
            }
            Event::WrongPassword { paused: Some(cxn::engine::Paused::Everyone) } => self.system(
                "⚠ too many wrong invite passwords in 10 min: password invite paused for everyone",
            ),
            Event::Knock { name, fingerprint } => {
                self.system(format!(
                    "🚪 {name} [{fingerprint}] wants to join: /approve {name} or /deny {name}"
                ));
                let room_id = room_id_hex(&self.net.id());
                self.ev.send(IpcEvent::JoinRequest { room_id, name, fingerprint });
            }
            // About whole rooms: the daemon's.
            Event::Entered | Event::Ended { .. } => {}
        }
        Ok(())
    }

    /// Host: would every member be able to make sense of this? The network
    /// has checked who wrote it, and when.
    fn check(&self, p: &Payload) -> std::result::Result<(), &'static str> {
        const BAD: &str = "the host couldn't verify it";
        match &p.body {
            Body::Msg { .. } => self.check_msg(p),
            Body::File { file_id, nonce, ct } => {
                let known = self.chat.files.contains_key(file_id);
                match self.open_file_meta(p, file_id, nonce, ct) {
                    Ok(_) if !known => Ok(()),
                    _ => Err(BAD),
                }
            }
            // Replacing a running call would kick everyone out of it.
            Body::Call { .. } if self.chat.call.is_some() => Err("a call is already running here"),
            Body::Call { call_id, nonce, ct } => {
                self.open_call_meta(p, call_id, nonce, ct).map(|_| ()).map_err(|_| BAD)
            }
            _ => Err(BAD),
        }
    }

    /// Interpret a block that's already part of the chain.
    fn apply_block(&mut self, block: &Block, author: String, mine: bool) -> Result<()> {
        let p = &block.payload;
        match &p.body {
            Body::Msg { .. } => self.apply_msg(block, author, mine),
            Body::File { file_id, nonce, ct } => {
                let meta = self.open_file_meta(p, file_id, nonce, ct)?;
                self.apply_file(p.author, author, mine, *file_id, &meta)
            }
            Body::Call { call_id, nonce, ct } => {
                let meta = self.open_call_meta(p, call_id, nonce, ct)?;
                self.apply_call(p.author, author, mine, *call_id, &meta);
                Ok(())
            }
            // The network's own.
            _ => Ok(()),
        }
    }

    /// Once a second.
    fn tick(&mut self, now: Instant) {
        self.expire_lines(now);
        self.fail_stalled_files();
    }
}

pub struct Daemon {
    pub data_dir: PathBuf,
    /// Private, so that every change goes through [`Daemon::change`] or
    /// [`Daemon::room`] and is followed by what it means for the chat.
    node: Node,
    chats: HashMap<RoomId, Chat>,
    pub aliases: Vec<AliasEntry>,
    pub active: Option<usize>,
    /// Browser client enabled (`--web`): invites also get a web link.
    pub web: Option<WebInfo>,
    /// The browser client's files, for whoever asks for them.
    pub web_files: Arc<Option<crate::web::WebServe>>,
    /// Radio link (`--radio`), for rooms moved off IP.
    pub radio: Option<crate::radio::RadioHw>,
    pub events: Events,
    pub power: Power,
    /// Each client holds one.
    pub clients: Arc<()>,
    /// When the last one came, if any did.
    pub came: Option<std::time::Instant>,
}

impl App for Daemon {
    type Work = Incoming;

    fn node(&mut self) -> &mut Node {
        &mut self.node
    }

    fn on_event(&mut self, id: RoomId, event: Event) {
        match event {
            Event::Entered => self.open_chat(&id, None),
            Event::Ended { name, reason, told } => self.room_ended(&id, name, &reason, told),
            event => {
                let Some(mut room) = self.split(&id) else { return };
                if let (Err(e), false) = (room.on_event(event), room.net.is_host()) {
                    self.node.broken(&id, &e);
                }
            }
        }
    }

    fn on_message(&mut self, id: RoomId, from: PeerKind, msg: WireMsg) -> Option<Incoming> {
        if let (PeerKind::Host, WireMsg::RadioGo { room_id, .. }) = (from, &msg) {
            if *room_id == id {
                self.radio_go(&id, msg);
            }
            return None;
        }
        let mut room = self.split(&id)?;
        match (from, msg) {
            (_, m @ WireMsg::FileChunk { .. }) => return room.on_chunk(from, m),
            (_, m @ WireMsg::Voice { .. }) => room.on_voice(from, m),
            (_, WireMsg::CallPresence { call_id, member, joined, .. }) => {
                room.on_presence(from, call_id, member, joined)
            }
            (PeerKind::Host, WireMsg::CallInfo { call_id, epoch, nonce, ct, participants }) => {
                // Not evidence of anything if it doesn't open: no call, then.
                let _ = room.on_call_info((call_id, epoch), (&nonce, &ct), participants);
            }
            _ => {}
        }
        None
    }

    async fn work(shared: &Shared, id: RoomId, from: PeerKind, work: Incoming) {
        work.run(shared, id, from).await
    }

    fn on_tick(&mut self) {
        let now = Instant::now();
        let ids: Vec<RoomId> = self.chats.keys().copied().collect();
        for id in ids {
            let Some(mut room) = self.split(&id) else { continue };
            // Each room is its own fault domain.
            if contain(|| room.tick(now)).is_err() {
                self.node.fault(&id);
            }
        }
        self.radio_tick();
        self.refresh_power();
    }

    /// Browsers speak HTTP (or TLS) first: serve the client, or bridge a
    /// WebSocket into the same path every peer takes. Peers speak Noise
    /// directly.
    async fn screen(shared: &Shared, stream: TcpStream) -> Option<Box<dyn Stream>> {
        let web = lock(shared).web_files.clone();
        let Some(web) = web.as_ref() else { return Some(Box::new(stream)) };
        match crate::web::sniff(&stream).await {
            crate::web::Sniff::Peer => Some(Box::new(stream)),
            kind => match crate::web::serve(stream, kind, web).await {
                Ok(Some(ws)) => Some(Box::new(ws)),
                _ => None,
            },
        }
    }
}

impl Daemon {
    pub fn new(data_dir: PathBuf, transport: Arc<Transport>, keep_awake: bool) -> Self {
        Self {
            data_dir,
            node: Node::new(transport),
            chats: HashMap::new(),
            aliases: Vec::new(),
            active: None,
            web: None,
            web_files: Arc::new(None),
            radio: None,
            events: Events::new(),
            power: Power::new(keep_awake),
            clients: Arc::default(),
            came: None,
        }
    }

    /// The networks, to look at.
    pub fn node(&self) -> &Node {
        &self.node
    }

    pub fn rooms(&self) -> impl Iterator<Item = (&Network, &Chat)> {
        self.node.networks().filter_map(|n| Some((n, self.chats.get(&n.id())?)))
    }

    /// Change something about the networks, and let the chat catch up.
    pub fn change<T>(&mut self, f: impl FnOnce(&mut Node) -> T) -> T {
        let res = f(&mut self.node);
        cxn::engine::pump(self);
        res
    }

    /// Do something in a room, if it exists, and let the chat catch up.
    pub fn room<T>(&mut self, id: &RoomId, f: impl FnOnce(&mut Room) -> T) -> Option<T> {
        let res = f(&mut self.split(id)?);
        cxn::engine::pump(self);
        Some(res)
    }

    /// The same, when it has to exist.
    pub fn in_room<T>(&mut self, id: &RoomId, f: impl FnOnce(&mut Room) -> Result<T>) -> Result<T> {
        self.room(id, f).ok_or_else(|| anyhow!("no such room"))?
    }

    fn split(&mut self, id: &RoomId) -> Option<Room<'_>> {
        Some(Room {
            net: self.node.network_mut(id)?,
            chat: self.chats.get_mut(id)?,
            ev: &self.events,
            data_dir: &self.data_dir,
        })
    }

    /// We're in a new network. `created`: it's ours.
    fn open_chat(&mut self, id: &RoomId, created: Option<&str>) {
        self.chats.insert(*id, Chat::default());
        if let Some(mut room) = self.split(id) {
            let host = room.net.host();
            let line = match created {
                Some(what) => room.describe(what),
                None => room.describe(&format!(
                    "joined · host {} [{}]",
                    host.name,
                    host.id.fingerprint()
                )),
            };
            room.system(line);
            room.emit();
        }
        self.refresh_power();
    }

    /// A network is gone: wipe what was said on it.
    fn room_ended(&mut self, id: &RoomId, name: String, reason: &str, told: bool) {
        let mut chat = self.chats.remove(id);
        if let Some(radio) = chat.as_mut().and_then(|c| c.radio.as_mut()) {
            self.radio_farewell(radio, reason, told);
        }
        let (room_id, reason) = (room_id_hex(id), reason.to_string());
        self.emit(IpcEvent::Nuked { room_id, name, reason });
        // Dropping it zeroizes the lines, file keys and the call's key.
        drop(chat);
        self.refresh_power();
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
            listen: self.node.transport().label(),
            power: self.power.label(),
            rooms: self.rooms().map(|(net, chat)| summary(net, chat)).collect(),
        }
    }

    fn refresh_power(&mut self) {
        self.power.set_active(!self.chats.is_empty());
    }

    /// `addr` comes from [`Transport::room_endpoint`]; the caller adds the
    /// onion.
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
        let cfg = RoomConfig {
            name: name.trim().to_string(),
            kill_mode,
            grace_secs,
            is_dm: dm,
            announce_only: opts.announce_only,
            ttl_secs: opts.ttl_secs,
            max_age_secs: opts.max_age_secs,
            resume: opts.resume,
        };
        let id = self.change(|n| n.create(me, cfg, opts.approve, addr))?;
        self.open_chat(&id, Some(if dm { "DM created" } else { "room created" }));
        Ok(id)
    }
}
