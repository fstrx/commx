//! Who gets into a network, and who gets thrown out: invites, joins,
//! approvals, locks, kicks and bans. All of it runs on the host.

use anyhow::{anyhow, bail, Result};
use commx_core::chain::Body;
use commx_core::crypto::{room_key_ctx, seal_to};
use commx_core::identity::verify;
use commx_core::invite::{check_password_proof, Invite};
use commx_core::room::{MemberInfo, MAX_MEMBERS};
use commx_core::text::valid_alias;
use commx_core::wire::{channel_binding, resume_bytes, WireMsg};
use commx_core::RoomId;
use rand::{rngs::OsRng, RngCore};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use unicode_security::confusable_detection::skeleton;
use unicode_security::MixedScript;
use zeroize::Zeroizing;

use crate::app::{Event, Step};
use crate::link::Peer;
use crate::network::{Network, Role};
use crate::node::Node;
use crate::Problem;

/// How long an invite lasts unless told otherwise.
pub const INVITE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_INVITE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Joiners who may wait for approval at once.
const MAX_WAITING: usize = 16;

/// A `cx1:` invite nobody (or not everybody) has used yet.
pub(crate) struct PendingInvite {
    pub room_id: RoomId,
    pub expires: Instant,
    pub uses: u32,
}

/// Someone at the door of a network that approves joins by hand.
pub(crate) struct Waiting {
    fingerprint: String,
    answer: oneshot::Sender<bool>,
}

/// Wrong passwords tolerated from one place within `PW_FAIL_WINDOW` before the
/// password invite stops answering there until older failures age out.
pub const PW_MAX_FAILS: usize = 5;
/// The same for everyone together, or guessing from many addresses would have
/// no limit.
pub const PW_MAX_FAILS_ALL: usize = 20;
const PW_FAIL_WINDOW: Duration = Duration::from_secs(10 * 60);

/// A reusable `cx2:` invite (host only). Lives and dies with the network.
pub(crate) struct PwInvite {
    token: [u8; 16],
    /// `invite::password_key`; wiped on drop.
    key: Zeroizing<[u8; 32]>,
    /// When, and from where.
    fails: VecDeque<(Instant, IpAddr)>,
}

/// Who gets no more tries at a password for now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paused {
    /// Whoever comes from the same address.
    Them,
    Everyone,
}

/// An IPv6 customer has at least a whole /64 to pick addresses from.
fn place(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        ip if ip.is_loopback() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) => Ipv6Addr::from(u128::from(ip) >> 64 << 64).into(),
        v4 => v4,
    }
}

impl PwInvite {
    /// Too many recent wrong passwords for someone from there to try? Over Tor
    /// everyone comes from this machine, so there it's one limit for all.
    fn paused(&mut self, now: Instant, from: IpAddr) -> Option<Paused> {
        while self.fails.front().is_some_and(|(t, _)| now.duration_since(*t) > PW_FAIL_WINDOW) {
            self.fails.pop_front();
        }
        let from = place(from);
        if self.fails.len() >= PW_MAX_FAILS_ALL {
            return Some(Paused::Everyone);
        }
        let theirs = self.fails.iter().filter(|(_, at)| *at == from).count();
        let who = if from.is_loopback() { Paused::Everyone } else { Paused::Them };
        (theirs >= PW_MAX_FAILS).then_some(who)
    }

    fn failed(&mut self, now: Instant, from: IpAddr) {
        self.fails.push_back((now, place(from)));
    }
}

/// How a joiner is authorised.
pub(crate) enum JoinAuth {
    /// Single-use `cx1:` token.
    Token([u8; 16]),
    /// `cx2:` token plus a channel-bound password proof.
    Password { token: [u8; 16], proof: [u8; 32], from: IpAddr },
}

impl Network {
    /// `addr`: where this machine is, unless the network has its own address.
    fn invite(&self, addr: Option<String>, token: [u8; 16], password: bool) -> String {
        Invite {
            addr: addr.unwrap_or_else(|| self.addr.clone()),
            host: self.host.id,
            room_id: self.id,
            token,
            password,
            onion_key: self.onion_key.as_ref().map(|k| *k.bytes()),
        }
        .encode()
    }
}

impl Node {
    fn find(&mut self, id: &RoomId) -> Result<&mut Network> {
        self.nets.get_mut(id).ok_or_else(|| anyhow!("no such room"))
    }

    fn hosted(&mut self, id: &RoomId) -> Result<&mut Network> {
        let net = self.find(id)?;
        if !net.is_host() {
            bail!("only the room host can do that");
        }
        Ok(net)
    }

    /// Host: a new invite. It lasts 10 minutes and lets one person in, unless
    /// told otherwise.
    pub fn make_invite(
        &mut self,
        id: &RoomId,
        ttl: Option<Duration>,
        uses: Option<u32>,
    ) -> Result<String> {
        let addr = self.transport.invite_addr();
        let net = self.nets.get(id).ok_or_else(|| anyhow!("no such room"))?;
        let Role::Host { peers } = &net.role else {
            bail!("only the room host can invite");
        };
        if let Some(place) = net.moved {
            bail!("{place} rooms can't take new members");
        }
        if net.cfg.is_dm && !peers.is_empty() {
            bail!("DM is full");
        }
        if net.locked {
            bail!(Problem::Locked);
        }
        let uses = uses.unwrap_or(1);
        if uses == 0 || uses as usize > MAX_MEMBERS {
            bail!("an invite can be for 1 to {MAX_MEMBERS} people");
        }
        let ttl = ttl.unwrap_or(INVITE_TTL);
        if ttl < Duration::from_secs(10) || ttl > MAX_INVITE_TTL {
            bail!("an invite can last from 10 seconds to 7 days");
        }
        let mut token = [0u8; 16];
        OsRng.fill_bytes(&mut token);
        let code = net.invite(addr, token, false);
        self.invites
            .insert(token, PendingInvite { room_id: *id, expires: Instant::now() + ttl, uses });
        Ok(code)
    }

    /// Check that a network can take a password invite (host only).
    pub fn can_pw_invite(&self, id: &RoomId) -> Result<()> {
        let net = self.nets.get(id).ok_or_else(|| anyhow!("no such room"))?;
        if !net.is_host() {
            bail!("only the room host can invite");
        }
        if net.cfg.is_dm {
            bail!("DMs only take single-use invites");
        }
        if let Some(place) = net.moved {
            bail!("{place} rooms can't take new members");
        }
        Ok(())
    }

    /// Install the network's reusable invite; `key` is
    /// `invite::password_key(password, id, token)`. Also returns whether it
    /// replaced an earlier one, which no longer works.
    pub fn install_pw_invite(
        &mut self,
        id: &RoomId,
        token: [u8; 16],
        key: Zeroizing<[u8; 32]>,
    ) -> Result<(String, bool)> {
        self.can_pw_invite(id)?;
        let addr = self.transport.invite_addr();
        let net = self.find(id)?;
        let old = net.pw_invite.replace(PwInvite { token, key, fails: VecDeque::new() });
        Ok((net.invite(addr, token, true), old.is_some()))
    }

    pub fn revoke_pw_invite(&mut self, id: &RoomId) -> Result<()> {
        self.can_pw_invite(id)?;
        if self.find(id)?.pw_invite.take().is_none() {
            bail!("this room has no password invite");
        }
        Ok(())
    }

    /// Host side, step one of a password join: prove our alias on this
    /// channel, but only to someone holding the current reusable invite.
    pub(crate) fn pw_hello(
        &mut self,
        id: &RoomId,
        token: &[u8; 16],
        handshake_hash: &[u8],
        from: IpAddr,
    ) -> std::result::Result<WireMsg, String> {
        let net = self.nets.get_mut(id).ok_or("invite invalid or revoked")?;
        let Some(pw) = net.pw_invite.as_mut().filter(|p| &p.token == token) else {
            return Err("invite invalid or revoked".into());
        };
        if pw.paused(Instant::now(), from).is_some() {
            return Err("too many wrong passwords; try again later".into());
        }
        Ok(WireMsg::HostProof {
            host: net.host.clone(),
            sig: net.me.sign(&channel_binding(handshake_hash, "host")),
        })
    }

    /// Is this joiner welcome? Checks everything and uses nothing up, so a
    /// joiner who picked a taken name can try again with the same invite.
    pub(crate) fn check_join(
        &mut self,
        id: &RoomId,
        auth: &JoinAuth,
        member: &MemberInfo,
        sig: &[u8],
        handshake_hash: &[u8],
    ) -> std::result::Result<(), String> {
        let deny = |s: &str| Err(s.to_string());
        match auth {
            JoinAuth::Token(token) => {
                let ok = self
                    .invites
                    .get(token)
                    .is_some_and(|i| i.room_id == *id && i.expires > Instant::now());
                if !ok {
                    return deny("invite invalid, used or expired");
                }
            }
            JoinAuth::Password { token, proof, from } => {
                let Some(net) = self.nets.get_mut(id) else {
                    return deny("invite invalid or revoked");
                };
                let Some(pw) = net.pw_invite.as_mut().filter(|p| p.token == *token) else {
                    return deny("invite invalid or revoked");
                };
                let now = Instant::now();
                if pw.paused(now, *from).is_some() {
                    return deny("too many wrong passwords; try again later");
                }
                if !check_password_proof(&pw.key, handshake_hash, proof) {
                    pw.failed(now, *from);
                    let paused = pw.paused(now, *from);
                    net.tell(Event::WrongPassword { paused });
                    return deny("wrong password");
                }
            }
        }
        if !verify(&member.id.sign_pk, &channel_binding(handshake_hash, "member"), sig) {
            return deny("bad identity proof");
        }
        if !valid_alias(&member.name) || !member.name.is_single_script() {
            return deny("bad alias name (letters and digits of one script, and _ - . +)");
        }
        let Some(net) = self.nets.get(id) else {
            return deny("room is gone");
        };
        let Role::Host { peers } = &net.role else {
            return deny("not hosted here");
        };
        if let Some(place) = net.moved {
            return Err(format!("the room has moved to {place}"));
        }
        if net.banned.contains(&member.id.sign_pk) {
            return deny("the host doesn't want you in this room");
        }
        if net.locked {
            return deny("the room is locked");
        }
        if net.cfg.is_dm && (!peers.is_empty() || !net.away.is_empty()) {
            return deny("DM is full");
        }
        if net.members.len() >= MAX_MEMBERS {
            return deny("the room is full");
        }
        // Either key: two members sharing one would confuse everything that
        // looks people up by it.
        if net
            .members
            .iter()
            .any(|m| m.id.sign_pk == member.id.sign_pk || m.id.dh_pk == member.id.dh_pk)
        {
            return deny("already a member");
        }
        // Names are display-only, but one that looks like someone else's makes
        // impersonation trivial.
        let look = lookalike(&member.name);
        if net.members.iter().any(|m| lookalike(&m.name) == look) {
            return deny("that alias name is taken in this room (or looks like one that is)");
        }
        Ok(())
    }

    /// Host side of a join. On success the JoinOk is already queued on `peer`.
    pub(crate) fn admit(
        &mut self,
        id: &RoomId,
        auth: &JoinAuth,
        member: MemberInfo,
        sig: &[u8],
        handshake_hash: &[u8],
        peer: Peer,
    ) -> std::result::Result<(), String> {
        self.check_join(id, auth, &member, sig, handshake_hash)?;
        let caps = self.caps();
        let net = self.nets.get_mut(id).ok_or("room is gone")?;
        let key = net.key().ok_or("internal error")?;
        let epoch = net.epoch();
        let sealed_key = seal_to(&member.id.dh_pk, key.as_bytes(), &room_key_ctx(id, epoch))
            .map_err(|_| "internal error")?;
        net.host_body(Body::Join { member: member.clone() }).map_err(|_| "internal error")?;
        peer.send(WireMsg::JoinOk {
            caps,
            cfg: net.cfg.clone(),
            host: net.host.clone(),
            host_sig: net.me.sign(&channel_binding(handshake_hash, "host")),
            epoch,
            sealed_key,
            members: net.members.clone(),
            next_seq: net.chain.next_seq,
            head: net.chain.head,
        });
        net.tunnels.features.insert(member.id.sign_pk, peer.features);
        if let Role::Host { peers } = &mut net.role {
            peers.insert(member.id.sign_pk, peer);
        }
        net.tell(Event::Linked(member.id.sign_pk));
        // Only now is the invite spent.
        if let JoinAuth::Token(token) = auth {
            if let Some(i) = self.invites.get_mut(token) {
                i.uses = i.uses.saturating_sub(1);
                if i.uses == 0 {
                    self.invites.remove(token);
                }
            }
        }
        Ok(())
    }

    /// A member whose connection broke is back on a new one.
    pub(crate) fn resume_member(
        &mut self,
        id: &RoomId,
        (member, next_seq, sig): ([u8; 32], u64, &[u8]),
        handshake_hash: &[u8],
        peer: Peer,
    ) -> std::result::Result<(), String> {
        let gone = "room is gone";
        let net = self.nets.get_mut(id).ok_or(gone)?;
        let name = net.name_of(&member).ok_or(gone)?;
        if !net.is_host() || !net.cfg.resume || net.moved.is_some() {
            return Err(gone.into());
        }
        if member == net.me.public().sign_pk
            || !verify(&member, &resume_bytes(handshake_hash, id, next_seq), sig)
        {
            return Err(gone.into());
        }
        let missed = net.chain.next_seq.checked_sub(next_seq).map(|n| n as usize);
        let Some(skip) = missed.and_then(|n| net.backlog.len().checked_sub(n)) else {
            return Err("you missed too much".into());
        };
        peer.send(WireMsg::ResumeOk {
            host_sig: net.me.sign(&channel_binding(handshake_hash, "host")),
        });
        for b in net.backlog.iter().skip(skip) {
            peer.send(WireMsg::Block(b.clone()));
        }
        net.away.remove(&member);
        if let Role::Host { peers } = &mut net.role {
            // Replaces (and so closes) the old connection if we hadn't
            // noticed it was dead.
            peers.insert(member, peer);
        }
        net.sweep_tunnels();
        net.tell(Event::Back { pk: member, name });
        Ok(())
    }

    /// Put a joiner in the waiting room and ask the user. `None`: this network
    /// doesn't do that.
    pub(crate) fn ask_approval(
        &mut self,
        id: &RoomId,
        member: &MemberInfo,
    ) -> std::result::Result<Option<oneshot::Receiver<bool>>, String> {
        let net = self.nets.get_mut(id).ok_or("room is gone")?;
        if !net.approve {
            return Ok(None);
        }
        net.waiting.retain(|_, w| !w.answer.is_closed());
        if net.waiting.len() >= MAX_WAITING || net.waiting.contains_key(&member.name) {
            return Err("someone else is waiting at the door; try again later".into());
        }
        let (answer, rx) = oneshot::channel();
        let (name, fingerprint) = (member.name.clone(), member.id.fingerprint());
        net.waiting.insert(name.clone(), Waiting { fingerprint: fingerprint.clone(), answer });
        net.tell(Event::Knock { name, fingerprint });
        Ok(Some(rx))
    }

    /// Host: let someone in who's waiting at the door, or turn them away.
    /// Returns their fingerprint.
    pub fn answer(&mut self, id: &RoomId, name: &str, allow: bool) -> Result<String> {
        let w = self
            .find(id)?
            .waiting
            .remove(name)
            .ok_or_else(|| anyhow!("nobody called '{name}' is waiting"))?;
        if w.answer.send(allow).is_err() {
            bail!("{name} gave up waiting");
        }
        Ok(w.fingerprint)
    }

    /// Host: no more joins, or joins again.
    pub fn set_locked(&mut self, id: &RoomId, locked: bool) -> Result<()> {
        self.hosted(id)?.locked = locked;
        Ok(())
    }

    /// Host: remove a member. The network lives on whatever its kill mode:
    /// this is a decision, not a drop.
    pub fn kick(&mut self, id: &RoomId, name: &str, ban: bool) -> Result<()> {
        let net = self.hosted(id)?;
        if let Some(place) = net.moved {
            bail!("{place} rooms can't remove members by hand yet");
        }
        let who = net
            .members
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.id.sign_pk)
            .ok_or_else(|| anyhow!("no member called '{name}'"))?;
        if who == net.me.public().sign_pk {
            bail!(Problem::Yourself);
        }
        if ban {
            net.banned.insert(who);
        }
        net.send_to(
            &who,
            WireMsg::Removed {
                room_id: *id,
                reason: if ban { "banned by the host" } else { "removed by the host" }.into(),
            },
        );
        self.remove_member(id, who);
        Ok(())
    }

    /// Host: take a member out of the network and change the key, so they
    /// can't read what comes next.
    pub(crate) fn remove_member(&mut self, id: &RoomId, pk: [u8; 32]) {
        let Some(net) = self.nets.get_mut(id) else { return };
        if let Role::Host { peers } = &mut net.role {
            peers.remove(&pk);
        }
        net.away.remove(&pk);
        net.sweep_tunnels();
        net.tell(Event::Unlinked(pk));
        net.steps.push_back(Step::Remove(pk));
    }

    /// The program has said what it had to say about them.
    pub(crate) fn finish_removal(&mut self, id: &RoomId, pk: [u8; 32]) {
        let Some(net) = self.nets.get_mut(id) else { return };
        if net.host_body(Body::Leave { sign_pk: pk }).and_then(|_| net.rotate_key()).is_err() {
            self.end(id, "key rotation failed", true);
        }
    }
}

/// What a name looks like, ignoring case and which script its letters are
/// from: "alice" with a Cyrillic "а" gives the same as "alice".
fn lookalike(name: &str) -> String {
    let lower: String = skeleton(&name.to_lowercase()).collect();
    skeleton(&lower.to_lowercase()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guessing_passwords_pauses_those_who_guess() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let new =
            || PwInvite { token: [0; 16], key: Zeroizing::new([0; 32]), fails: VecDeque::new() };
        let now = Instant::now();
        let mut pw = new();
        let fail = |pw: &mut PwInvite, from: &str, n: usize| {
            (0..n).for_each(|_| pw.failed(now, ip(from)));
        };
        fail(&mut pw, "192.0.2.1", PW_MAX_FAILS - 1);
        assert_eq!(pw.paused(now, ip("192.0.2.1")), None);
        fail(&mut pw, "::ffff:192.0.2.1", 1);
        assert_eq!(pw.paused(now, ip("192.0.2.1")), Some(Paused::Them));
        assert_eq!(pw.paused(now, ip("192.0.2.2")), None, "others may still try");
        // One home, many IPv6 addresses.
        fail(&mut pw, "2001:db8:0:1::1", 2);
        fail(&mut pw, "2001:db8:0:1:ffff::2", 3);
        assert_eq!(pw.paused(now, ip("2001:db8:0:1::3")), Some(Paused::Them));
        assert_eq!(pw.paused(now, ip("2001:db8:0:2::1")), None);
        // From many places: all have to wait.
        for i in 0..PW_MAX_FAILS_ALL - 2 * PW_MAX_FAILS {
            assert_eq!(pw.paused(now, ip("192.0.2.2")), None);
            fail(&mut pw, &format!("198.51.100.{i}"), 1);
        }
        assert_eq!(pw.paused(now, ip("192.0.2.2")), Some(Paused::Everyone));
        let later = now + PW_FAIL_WINDOW + Duration::from_secs(1);
        assert_eq!(pw.paused(later, ip("192.0.2.1")), None);
        // Over Tor nobody can be told apart.
        let mut pw = new();
        fail(&mut pw, "127.0.0.1", PW_MAX_FAILS);
        assert_eq!(pw.paused(now, ip("127.0.0.1")), Some(Paused::Everyone));
        assert_eq!(pw.paused(now, ip("::1")), Some(Paused::Everyone));
    }

    #[test]
    fn names_that_look_alike_count_as_the_same() {
        for (a, b) in [
            ("alice", "Alice"),
            ("alice", "\u{0430}lice"),
            ("bob", "b\u{043E}b"),
            ("paypal", "paypa1"),
        ] {
            assert_eq!(lookalike(a), lookalike(b), "{a} / {b}");
        }
        assert_ne!(lookalike("alice"), lookalike("alicia"));
        assert_ne!(lookalike("ann"), lookalike("ana"));
        assert!(!"\u{0430}lice".is_single_script(), "mixed scripts are refused outright");
        assert!("мария".is_single_script() && "alice_2".is_single_script());
    }
}
