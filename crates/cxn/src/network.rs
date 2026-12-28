//! One network we're in: its members, their shared keys, the signed chain
//! that keeps the host honest, and the links to the others.

use anyhow::{anyhow, bail, Result};
use commx_core::chain::{Block, Body, Chain, Payload};
use commx_core::crypto::{open_sealed, room_key_ctx, seal_to, RoomKey};
use commx_core::identity::Identity;
use commx_core::pending::{Kind, PendingSubmits};
use commx_core::room::{MemberInfo, RoomConfig};
use commx_core::secmem::Locked;
use commx_core::text::clean;
use commx_core::wire::WireMsg;
use commx_core::RoomId;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::admit::{PwInvite, Waiting};
use crate::app::{Event, PeerKind, Step, Submission};
use crate::link::{Outgoing, Peer, Targets};
use crate::tunnel::{Gone, Tunnels};

// One per network, and it stays where it is.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Role {
    Host { peers: HashMap<[u8; 32], Peer> },
    Member { host: Peer },
}

/// How a member is connected, as far as we can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    Connected,
    /// Connected, but not keeping up.
    Slow,
    /// The link broke; they may still come back.
    Away,
}

/// Milliseconds on a monotonic clock, for the submit tracker.
pub fn mono_ms(at: Instant) -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    at.saturating_duration_since(*START.get_or_init(Instant::now)).as_millis() as u64
}

pub struct Network {
    pub(crate) id: RoomId,
    pub(crate) cfg: RoomConfig,
    pub(crate) me: Arc<Identity>,
    pub(crate) host: MemberInfo,
    pub(crate) members: Vec<MemberInfo>,
    keys: HashMap<u32, RoomKey>,
    epoch: u32,
    pub(crate) chain: Chain,
    pub(crate) role: Role,
    pub(crate) last_hb: Instant,
    /// Where invites point (host only).
    pub(crate) addr: String,
    /// This network's onion service, taken down when it ends (Tor mode, host
    /// only).
    pub(crate) onion: Option<String>,
    /// Goes into its invites: without it nobody can reach the onion service.
    pub(crate) onion_key: Option<Locked<32>>,
    /// Member, networks that allow coming back: where the host is.
    pub(crate) dial: Option<(String, Option<Locked<32>>)>,
    pub(crate) over_tor: bool,
    /// Reusable password invite, if the host made one.
    pub(crate) pw_invite: Option<PwInvite>,
    /// Set once the network continues somewhere else (see [`Self::move_to`]):
    /// its links are ignored from then on.
    pub(crate) moved: Option<&'static str>,
    /// Member: own submissions waiting to come back from the host (OPEN-1).
    pub(crate) pending: PendingSubmits,
    /// Newest block each member had seen when they last wrote something.
    seen_by: HashMap<[u8; 32], u64>,
    pub(crate) created: Instant,
    /// Host: when the key last changed, and blocks under it since.
    key_since: Instant,
    key_msgs: u32,
    /// Host: no more joins.
    pub(crate) locked: bool,
    /// Host: joiners wait until the user lets them in.
    pub(crate) approve: bool,
    pub(crate) waiting: HashMap<String, Waiting>,
    pub(crate) banned: HashSet<[u8; 32]>,
    /// Host, networks that allow coming back: recent blocks (ciphertext) for
    /// members who missed them, and members whose connection broke.
    pub(crate) backlog: VecDeque<Block>,
    pub(crate) away: HashMap<[u8; 32], Instant>,
    /// Member: the connection broke at this time and we're trying to return.
    pub(crate) lost: Option<Instant>,
    /// Ends the network's own listener (Tor mode) when this is dropped.
    pub(crate) listener: Option<oneshot::Sender<()>>,
    pub(crate) tunnels: Tunnels,
    /// What the program on top hasn't been told yet.
    pub(crate) steps: VecDeque<Step>,
    /// Test-only fault injection point ("wire" / "tick" / "drop").
    #[cfg(debug_assertions)]
    pub fault_armed: Option<&'static str>,
    /// Hostile-member tests resend it.
    #[cfg(debug_assertions)]
    last_submit: Option<Payload>,
}

/// What a new `Network` can't default.
pub(crate) struct Base {
    pub cfg: RoomConfig,
    pub me: Arc<Identity>,
    pub host: MemberInfo,
    pub members: Vec<MemberInfo>,
    pub key: RoomKey,
    pub epoch: u32,
    pub chain: Chain,
    pub role: Role,
    pub addr: String,
    pub over_tor: bool,
}

/// The host changes the key this often while people talk, so a key taken
/// from memory opens an hour of recorded messages, not the network's whole
/// life.
const KEY_MAX_AGE: Duration = Duration::from_secs(60 * 60);
const KEY_MAX_MSGS: u32 = 1000;
/// Blocks kept for members who come back.
const BACKLOG: usize = 256;

/// The host's answer to a payload that no honest client sends.
const BAD: &str = "the host couldn't verify it";

/// What we know about a network, and what we can do in it.
impl Network {
    pub(crate) fn new(b: Base) -> Self {
        let now = Instant::now();
        Self {
            tunnels: Tunnels::new(b.chain.next_seq, &b.members, b.over_tor),
            id: b.chain.room_id,
            cfg: b.cfg,
            me: b.me,
            host: b.host,
            members: b.members,
            keys: HashMap::from([(b.epoch, b.key)]),
            epoch: b.epoch,
            chain: b.chain,
            role: b.role,
            last_hb: now,
            addr: b.addr,
            onion: None,
            onion_key: None,
            dial: None,
            over_tor: b.over_tor,
            pw_invite: None,
            moved: None,
            pending: PendingSubmits::default(),
            seen_by: HashMap::new(),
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
            steps: VecDeque::new(),
            #[cfg(debug_assertions)]
            fault_armed: None,
            #[cfg(debug_assertions)]
            last_submit: None,
        }
    }

    pub fn id(&self) -> RoomId {
        self.id
    }

    pub fn config(&self) -> &RoomConfig {
        &self.cfg
    }

    pub fn me(&self) -> &Arc<Identity> {
        &self.me
    }

    /// Our own signing key: how the others name us.
    pub fn my_pk(&self) -> [u8; 32] {
        self.me.public().sign_pk
    }

    pub fn host(&self) -> &MemberInfo {
        &self.host
    }

    pub fn is_host(&self) -> bool {
        matches!(self.role, Role::Host { .. })
    }

    /// The host first, then in the order they joined.
    pub fn members(&self) -> &[MemberInfo] {
        &self.members
    }

    pub fn name_of(&self, pk: &[u8; 32]) -> Option<String> {
        self.members.iter().find(|m| &m.id.sign_pk == pk).map(|m| m.name.clone())
    }

    /// Where invites point (host only).
    pub fn addr(&self) -> &str {
        &self.addr
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Member: our link broke and we're trying to get back.
    pub fn is_lost(&self) -> bool {
        self.lost.is_some()
    }

    /// Host: is anyone's link broken, with time left to come back?
    pub fn anyone_away(&self) -> bool {
        !self.away.is_empty()
    }

    /// Hash of the newest block.
    pub fn head(&self) -> [u8; 32] {
        self.chain.head
    }

    /// Newest block this member had seen when they last wrote something.
    pub fn seen_by(&self, pk: &[u8; 32]) -> Option<u64> {
        self.seen_by.get(pk).copied()
    }

    /// How we're connected, in a word or two.
    pub fn link(&self) -> String {
        match &self.role {
            _ if self.lost.is_some() => "reconnecting".into(),
            _ if self.over_tor => "tor".into(),
            Role::Member { host } => host.link().to_string(),
            Role::Host { peers } => {
                let up = peers.values().filter(|p| p.link() == "udp").count();
                format!("udp {up}/{}", peers.len())
            }
        }
    }

    /// How another member is connected and how long ago we heard from them.
    /// Only the host knows this of everyone; members know it of the host.
    pub fn presence(&self, pk: &[u8; 32]) -> Option<(Presence, Duration)> {
        let peer = match &self.role {
            Role::Host { peers } => match (peers.get(pk), self.away.get(pk)) {
                (None, Some(since)) => return Some((Presence::Away, since.elapsed())),
                (p, _) => p?,
            },
            Role::Member { host } if *pk == self.host.id.sign_pk => host,
            Role::Member { .. } => return None,
        };
        let how = if peer.overflowed() { Presence::Slow } else { Presence::Connected };
        Some((how, peer.last_seen.elapsed()))
    }

    // Writing into the log.

    /// May we write here right now?
    pub fn can_write(&self) -> Result<()> {
        if self.cfg.announce_only && !self.is_host() {
            bail!("only the host can write in this room");
        }
        if self.lost.is_some() {
            bail!("reconnecting to the host; try again in a moment");
        }
        Ok(())
    }

    /// Which of the network's keys is current.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The current key itself, for a program that continues the network
    /// elsewhere.
    pub fn key(&self) -> Option<&RoomKey> {
        self.keys.get(&self.epoch)
    }

    /// Encrypt for all members, under the current key.
    pub fn encrypt(&self, plain: &[u8], aad: &[u8]) -> Result<([u8; 24], Vec<u8>)> {
        self.key().ok_or_else(|| anyhow!("no room key"))?.encrypt(plain, aad)
    }

    /// Decrypt something from a member.
    pub fn decrypt(
        &self,
        epoch: u32,
        nonce: &[u8; 24],
        ct: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.keys.get(&epoch).ok_or_else(|| anyhow!("unknown key epoch {epoch}"))?;
        key.decrypt(nonce, ct, aad)
    }

    /// Write something into the log. It's there once [`Event::Block`] brings
    /// it back, so everyone sees one order. For a member that takes a round
    /// trip to the host, and the result is what to ask
    /// [`Self::is_pending`] about.
    pub fn post(&mut self, kind: Kind, body: Body) -> Result<Option<Vec<u8>>> {
        let payload = Payload::new(&self.me, &self.chain, self.epoch, body);
        if self.is_host() {
            self.publish(payload)?;
            return Ok(None);
        }
        let sig = payload.author_sig.clone();
        self.submit(kind, payload);
        Ok(Some(sig))
    }

    /// Is this submission of ours still on its way?
    pub fn is_pending(&self, sig: &[u8]) -> bool {
        self.pending.waiting(sig)
    }

    /// Stop waiting for everything of this kind.
    pub fn forget_pending(&mut self, kind: Kind) {
        self.pending.forget(kind);
    }

    /// Member: hand a payload to the host and watch for it to come back.
    fn submit(&mut self, kind: Kind, payload: Payload) {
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

    /// Submit the last payload once more (hostile-member tests).
    #[cfg(debug_assertions)]
    pub fn debug_replay(&mut self) -> Result<()> {
        let p = self.last_submit.clone().ok_or_else(|| anyhow!("nothing sent yet"))?;
        self.submit(Kind::Message, p);
        Ok(())
    }

    /// Submit past every local check (hostile-member tests).
    #[cfg(debug_assertions)]
    pub fn debug_submit(&mut self, body: Body) {
        let payload = Payload::new(&self.me, &self.chain, self.epoch, body);
        self.submit(Kind::Message, payload);
    }

    /// Host: put a member's payload into the log.
    pub fn accept(&mut self, s: Submission) {
        let Submission { from, payload, checked_at } = s;
        let sig = payload.author_sig.clone();
        let res = if checked_at == self.chain.next_seq {
            Ok(())
        } else {
            // Something got in between: it may be a replay by now.
            self.check_submission(&from, &payload)
        };
        if let Err(why) = res.and_then(|()| self.publish(payload).map_err(|_| BAD)) {
            self.send_refusal(&from, sig, why);
        }
    }

    /// Host: don't. The author is told why.
    pub fn refuse(&mut self, s: Submission, why: &str) {
        self.send_refusal(&s.from, s.payload.author_sig, why);
    }

    fn send_refusal(&self, to: &[u8; 32], author_sig: Vec<u8>, reason: &str) {
        self.send_to(to, WireMsg::Refused { author_sig, reason: reason.to_string() });
    }

    // Sending things that aren't in the log.

    /// Send to every connection of this network (host: all members; member:
    /// host).
    pub fn send_all(&self, msg: impl Into<Outgoing>) {
        let msg = msg.into();
        match &self.role {
            Role::Host { peers } => peers.values().for_each(|p| p.send(msg.clone())),
            Role::Member { host } => host.send(msg),
        }
    }

    /// Host: send to one member, if they're connected.
    pub fn send_to(&self, pk: &[u8; 32], msg: impl Into<Outgoing>) {
        if let Role::Host { peers } = &self.role {
            if let Some(p) = peers.get(pk) {
                p.send(msg);
            }
        }
    }

    /// Voice: late frames are dropped, never queued. Host: to the members
    /// `to` picks; member: to the host.
    pub fn send_media(&self, msg: impl Into<Outgoing>, to: impl Fn(&[u8; 32]) -> bool) {
        let msg = msg.into();
        match &self.role {
            Role::Host { peers } => {
                peers.iter().filter(|(pk, _)| to(pk)).for_each(|(_, p)| p.send_media(msg.clone()))
            }
            Role::Member { host } => host.send_media(msg),
        }
    }

    /// The low-priority queues that lead to everyone. Waiting for space in
    /// them is what paces a big transfer.
    pub fn bulk_lanes(&self) -> Targets {
        match &self.role {
            Role::Host { peers } => peers.iter().map(|(pk, p)| (*pk, p.bulk())).collect(),
            Role::Member { host } => vec![(self.host.id.sign_pk, host.bulk())],
        }
    }

    /// Host: the ordinary queue to one member. It outlives the link by what's
    /// still in it.
    pub fn control_lane(&self, pk: &[u8; 32]) -> Option<mpsc::Sender<Outgoing>> {
        match &self.role {
            Role::Host { peers } => peers.get(pk).map(Peer::sender),
            Role::Member { .. } => None,
        }
    }

    /// Host: may this member send another small notice, or is it too often?
    pub fn allow_notice(&mut self, pk: &[u8; 32]) -> bool {
        match &mut self.role {
            Role::Host { peers } => peers.get_mut(pk).is_some_and(|p| p.notices.take()),
            Role::Member { .. } => false,
        }
    }

    /// We heard from this peer, or it only seems quiet because of us.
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

    // Continuing somewhere else.

    /// The network goes on over something else, which the program looks
    /// after: `place` is its name ("radio"). The keys used here are wiped, the
    /// host lets go of its links, and liveness is the program's business now.
    /// Returns how many of our submissions can't come back any more.
    pub fn move_to(&mut self, place: &'static str, grace_secs: u64) -> usize {
        self.moved = Some(place);
        self.cfg.grace_secs = grace_secs;
        self.keys.clear();
        self.pw_invite = None;
        self.backlog.clear();
        if let Role::Host { peers } = &mut self.role {
            peers.clear();
        }
        self.tunnels.end(Gone::Network(format!("it moved to {place}")));
        self.pending.clear()
    }

    /// After [`Self::move_to`]: this member is gone over there.
    pub fn drop_member(&mut self, id: &commx_core::identity::PublicIdentity) {
        self.members.retain(|m| m.id != *id);
    }
}

/// The chain and the keys.
impl Network {
    pub(crate) fn tell(&mut self, e: Event) {
        self.steps.push_back(Step::Tell(e));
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
    fn apply(&mut self, block: Block) -> Result<()> {
        let p = &block.payload;
        let mine = p.author == self.me.public().sign_pk;
        if mine {
            self.pending.confirm(&p.author_sig);
        }
        let from_host = p.author == self.host.id.sign_pk;
        self.seen_by.insert(p.author, p.seen_seq);
        let what = match &p.body {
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
                self.tell(Event::KeyChanged { epoch: *new_epoch });
                return Ok(());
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
                self.note_members(Some(member.id.sign_pk));
                self.tell(Event::Joined(member));
                return Ok(());
            }
            Body::Leave { sign_pk } => {
                if !from_host {
                    bail!("leave not from host");
                }
                let name = self.name_of(sign_pk).unwrap_or_else(|| "?".into());
                self.members.retain(|m| &m.id.sign_pk != sign_pk);
                self.seen_by.remove(sign_pk);
                self.note_members(None);
                self.sweep_tunnels();
                self.tell(Event::Left { pk: *sign_pk, name });
                return Ok(());
            }
            Body::Msg { .. } => "message",
            Body::File { .. } => "file",
            Body::Call { .. } => "call",
        };
        let author = self.name_of(&p.author).ok_or_else(|| anyhow!("{what} from non-member"))?;
        self.tell(Event::Block { block, author, mine });
        Ok(())
    }

    /// Host: sequence a payload, fan it out, apply it here.
    fn publish(&mut self, payload: Payload) -> Result<()> {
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
        self.apply(block)
    }

    pub(crate) fn host_body(&mut self, body: Body) -> Result<()> {
        let payload = Payload::new(&self.me, &self.chain, self.epoch, body);
        self.publish(payload)
    }

    /// Host: new key for whoever is still here.
    pub(crate) fn rotate_key(&mut self) -> Result<()> {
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
        self.host_body(Body::KeyRotate { new_epoch, sealed })?;
        self.set_key(new_epoch, key);
        Ok(())
    }

    /// Host: is the key due for a change, with anyone here to change it for?
    pub(crate) fn key_is_stale(&self, now: Instant) -> bool {
        let old = self.key_msgs >= KEY_MAX_MSGS
            || (self.key_msgs > 0 && now.duration_since(self.key_since) >= KEY_MAX_AGE);
        self.is_host() && self.members.len() > 1 && old
    }

    /// Host: a member asked us to sequence something. Refuses anything an
    /// honest client wouldn't send and anything members couldn't check, so
    /// one bad member can't trip everyone's integrity check. The reason goes
    /// back to the author. What passes is the program's to judge.
    pub(crate) fn submitted(&mut self, from: [u8; 32], payload: Payload) {
        let allowed = match &mut self.role {
            Role::Host { peers } => peers.get_mut(&from).is_some_and(|p| p.submits.take()),
            Role::Member { .. } => false,
        };
        let res = if allowed {
            self.check_submission(&from, &payload)
        } else {
            Err("you're sending too fast")
        };
        match res {
            Ok(()) => {
                let checked_at = self.chain.next_seq;
                self.tell(Event::Submitted(Submission { from, payload, checked_at }));
            }
            Err(why) => self.send_refusal(&from, payload.author_sig, why),
        }
    }

    fn check_submission(
        &self,
        from: &[u8; 32],
        payload: &Payload,
    ) -> std::result::Result<(), &'static str> {
        if payload.author != *from || self.chain.check_payload(payload).is_err() {
            return Err(BAD);
        }
        if !payload.body.within_limits() {
            return Err("too large");
        }
        if self.cfg.announce_only {
            return Err("only the host can write here");
        }
        match payload.body {
            Body::Msg { .. } | Body::File { .. } | Body::Call { .. } => Ok(()),
            // Only ever written by the host itself.
            Body::KeyRotate { .. } | Body::Join { .. } | Body::Leave { .. } => Err(BAD),
        }
    }

    /// Member: a block from the host. Any error means the network has to go.
    pub(crate) fn member_block(&mut self, block: Block) -> Result<()> {
        self.chain.verify_append(&block)?;
        self.apply(block)
    }
}
