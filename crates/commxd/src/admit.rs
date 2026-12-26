//! Who gets into a room, and who gets thrown out: invites, joins, approvals,
//! locks, kicks and bans. All of it runs on the host.

use anyhow::{anyhow, bail, Result};
use commx_core::chain::Body;
use commx_core::crypto::{room_key_ctx, seal_to};
use commx_core::identity::verify;
use commx_core::invite::{check_password_proof, Invite};
use commx_core::ipc::IpcEvent;
use commx_core::room::{MemberInfo, MAX_MEMBERS};
use commx_core::text::valid_alias;
use commx_core::wire::{channel_binding, resume_bytes, Caps, WireMsg};
use commx_core::{room_id_hex, RoomId};
use rand::{rngs::OsRng, RngCore};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use unicode_security::confusable_detection::skeleton;
use unicode_security::MixedScript;
use zeroize::Zeroizing;

use crate::state::{Daemon, Peer, Role};

pub const INVITE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_INVITE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Joiners who may wait for approval at once.
const MAX_WAITING: usize = 16;

/// A `cx1:` invite nobody (or not everybody) has used yet.
pub struct PendingInvite {
    pub room_id: RoomId,
    pub expires: Instant,
    pub uses: u32,
}

/// Someone at the door of a room that approves joins by hand.
pub struct Waiting {
    pub fingerprint: String,
    pub answer: oneshot::Sender<bool>,
}

/// Wrong passwords tolerated per room within `PW_FAIL_WINDOW` before the
/// password invite stops answering until older failures age out.
pub const PW_MAX_FAILS: usize = 5;
pub const PW_FAIL_WINDOW: Duration = Duration::from_secs(10 * 60);

/// A reusable `cx2:` invite (host only). Lives and dies with the room.
pub struct PwInvite {
    pub token: [u8; 16],
    /// `invite::password_key`; wiped on drop.
    pub key: Zeroizing<[u8; 32]>,
    pub fails: VecDeque<Instant>,
}

impl PwInvite {
    /// Too many recent wrong passwords?
    pub fn locked(&mut self, now: Instant) -> bool {
        while self.fails.front().is_some_and(|t| now.duration_since(*t) > PW_FAIL_WINDOW) {
            self.fails.pop_front();
        }
        self.fails.len() >= PW_MAX_FAILS
    }
}

/// How a joiner is authorised.
pub enum JoinAuth {
    /// Single-use `cx1:` token.
    Token([u8; 16]),
    /// `cx2:` token plus a channel-bound password proof.
    Password { token: [u8; 16], proof: [u8; 32] },
}

impl Daemon {
    pub fn make_invite(
        &mut self,
        room_id: &RoomId,
        ttl: Option<Duration>,
        uses: Option<u32>,
    ) -> Result<String> {
        let room = self.rooms.get(room_id).ok_or_else(|| anyhow!("no such room"))?;
        let Role::Host { peers } = &room.role else {
            bail!("only the room host can invite");
        };
        if room.radio.is_some() {
            bail!("radio rooms can't take new members");
        }
        if room.cfg.is_dm && !peers.is_empty() {
            bail!("DM is full");
        }
        if room.locked {
            bail!("the room is locked (/room open first)");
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
        let invite = Invite {
            addr: room.addr.clone(),
            host: room.host.id,
            room_id: *room_id,
            token,
            password: false,
            onion_key: room.onion_key.as_ref().map(|k| *k.bytes()),
        };
        self.invites.insert(
            token,
            PendingInvite { room_id: *room_id, expires: Instant::now() + ttl, uses },
        );
        Ok(invite.encode())
    }

    /// Check that a room can take a password invite (host only).
    pub fn can_pw_invite(&self, room_id: &RoomId) -> Result<()> {
        let room = self.rooms.get(room_id).ok_or_else(|| anyhow!("no such room"))?;
        if !matches!(room.role, Role::Host { .. }) {
            bail!("only the room host can invite");
        }
        if room.cfg.is_dm {
            bail!("DMs only take single-use invites");
        }
        if room.radio.is_some() {
            bail!("radio rooms can't take new members");
        }
        Ok(())
    }

    /// Install (or replace) the room's reusable invite; `key` is
    /// `invite::password_key(password, room_id, token)`.
    pub fn install_pw_invite(
        &mut self,
        room_id: &RoomId,
        token: [u8; 16],
        key: Zeroizing<[u8; 32]>,
    ) -> Result<String> {
        self.can_pw_invite(room_id)?;
        let ev = self.events.clone();
        let room = self.rooms.get_mut(room_id).ok_or_else(|| anyhow!("no such room"))?;
        let replaced =
            room.pw_invite.replace(PwInvite { token, key, fails: VecDeque::new() }).is_some();
        room.system(
            &ev,
            if replaced {
                "password invite replaced; the old one no longer works"
            } else {
                "password invite created"
            },
        );
        let invite = Invite {
            addr: room.addr.clone(),
            host: room.host.id,
            room_id: *room_id,
            token,
            password: true,
            onion_key: room.onion_key.as_ref().map(|k| *k.bytes()),
        };
        Ok(invite.encode())
    }

    pub fn revoke_pw_invite(&mut self, room_id: &RoomId) -> Result<()> {
        self.can_pw_invite(room_id)?;
        let ev = self.events.clone();
        let room = self.rooms.get_mut(room_id).ok_or_else(|| anyhow!("no such room"))?;
        if room.pw_invite.take().is_none() {
            bail!("this room has no password invite");
        }
        room.system(&ev, "password invite revoked");
        Ok(())
    }

    /// Host side, step one of a password join: prove our alias on this
    /// channel, but only to someone holding the current reusable invite.
    pub fn pw_hello(
        &mut self,
        room_id: &RoomId,
        token: &[u8; 16],
        handshake_hash: &[u8],
    ) -> std::result::Result<WireMsg, String> {
        let room = self.rooms.get_mut(room_id).ok_or("invite invalid or revoked")?;
        let Some(pw) = room.pw_invite.as_mut().filter(|p| &p.token == token) else {
            return Err("invite invalid or revoked".into());
        };
        if pw.locked(Instant::now()) {
            return Err("too many wrong passwords; try again later".into());
        }
        Ok(WireMsg::HostProof {
            host: room.host.clone(),
            sig: room.me.sign(&channel_binding(handshake_hash, "host")),
        })
    }

    /// Is this joiner welcome? Checks everything and uses nothing up, so a
    /// joiner who picked a taken name can try again with the same invite.
    pub fn check_join(
        &mut self,
        room_id: &RoomId,
        auth: &JoinAuth,
        member: &MemberInfo,
        sig: &[u8],
        handshake_hash: &[u8],
    ) -> std::result::Result<(), String> {
        let deny = |s: &str| Err(s.to_string());
        let ev = self.events.clone();
        match auth {
            JoinAuth::Token(token) => {
                let ok = self
                    .invites
                    .get(token)
                    .is_some_and(|i| i.room_id == *room_id && i.expires > Instant::now());
                if !ok {
                    return deny("invite invalid, used or expired");
                }
            }
            JoinAuth::Password { token, proof } => {
                let Some(room) = self.rooms.get_mut(room_id) else {
                    return deny("invite invalid or revoked");
                };
                let Some(pw) = room.pw_invite.as_mut().filter(|p| p.token == *token) else {
                    return deny("invite invalid or revoked");
                };
                let now = Instant::now();
                if pw.locked(now) {
                    return deny("too many wrong passwords; try again later");
                }
                if !check_password_proof(&pw.key, handshake_hash, proof) {
                    pw.fails.push_back(now);
                    let locked = pw.locked(now);
                    let line = if locked {
                        format!(
                            "⚠ wrong invite password ({PW_MAX_FAILS} in 10 min): password invite paused"
                        )
                    } else {
                        "⚠ someone tried the password invite with a wrong password".into()
                    };
                    room.system(&ev, line);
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
        let Some(room) = self.rooms.get(room_id) else {
            return deny("room is gone");
        };
        let Role::Host { peers } = &room.role else {
            return deny("not hosted here");
        };
        if room.radio.is_some() {
            return deny("the room has moved to radio");
        }
        if room.banned.contains(&member.id.sign_pk) {
            return deny("the host doesn't want you in this room");
        }
        if room.locked {
            return deny("the room is locked");
        }
        if room.cfg.is_dm && (!peers.is_empty() || !room.away.is_empty()) {
            return deny("DM is full");
        }
        if room.members.len() >= MAX_MEMBERS {
            return deny("the room is full");
        }
        // Either key: two members sharing one would confuse everything that
        // looks people up by it.
        if room
            .members
            .iter()
            .any(|m| m.id.sign_pk == member.id.sign_pk || m.id.dh_pk == member.id.dh_pk)
        {
            return deny("already a member");
        }
        // Names are display-only, but one that looks like someone else's makes
        // impersonation trivial.
        let look = lookalike(&member.name);
        if room.members.iter().any(|m| lookalike(&m.name) == look) {
            return deny("that alias name is taken in this room (or looks like one that is)");
        }
        Ok(())
    }

    /// Host side of a join. On success the JoinOk is already queued on `peer`.
    pub fn admit(
        &mut self,
        room_id: RoomId,
        auth: &JoinAuth,
        member: MemberInfo,
        sig: &[u8],
        handshake_hash: &[u8],
        peer: Peer,
    ) -> std::result::Result<(), String> {
        self.check_join(&room_id, auth, &member, sig, handshake_hash)?;
        let ev = self.events.clone();
        let room = self.rooms.get_mut(&room_id).ok_or("room is gone")?;
        let key = room.keys.get(&room.epoch).ok_or("internal error")?;
        let sealed_key =
            seal_to(&member.id.dh_pk, key.as_bytes(), &room_key_ctx(&room_id, room.epoch))
                .map_err(|_| "internal error")?;
        room.host_body(&ev, Body::Join { member: member.clone() }).map_err(|_| "internal error")?;
        peer.send(WireMsg::JoinOk {
            caps: Caps::OURS,
            cfg: room.cfg.clone(),
            host: room.host.clone(),
            host_sig: room.me.sign(&channel_binding(handshake_hash, "host")),
            epoch: room.epoch,
            sealed_key,
            members: room.members.clone(),
            next_seq: room.chain.next_seq,
            head: room.chain.head,
        });
        if let Some(call) = room.call_handover() {
            peer.send(call);
        }
        if let Role::Host { peers } = &mut room.role {
            peers.insert(member.id.sign_pk, peer);
        }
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
    pub fn resume_member(
        &mut self,
        room_id: RoomId,
        (member, next_seq, sig): ([u8; 32], u64, &[u8]),
        handshake_hash: &[u8],
        peer: Peer,
    ) -> std::result::Result<(), String> {
        let ev = self.events.clone();
        let gone = "room is gone";
        let room = self.rooms.get_mut(&room_id).ok_or(gone)?;
        let name = room.name_of(&member).ok_or(gone)?;
        if !room.is_host() || !room.cfg.resume || room.radio.is_some() {
            return Err(gone.into());
        }
        if member == room.me.public().sign_pk
            || !verify(&member, &resume_bytes(handshake_hash, &room_id, next_seq), sig)
        {
            return Err(gone.into());
        }
        let missed = room.chain.next_seq.checked_sub(next_seq).map(|n| n as usize);
        let Some(skip) = missed.and_then(|n| room.backlog.len().checked_sub(n)) else {
            return Err("you missed too much".into());
        };
        peer.send(WireMsg::ResumeOk {
            host_sig: room.me.sign(&channel_binding(handshake_hash, "host")),
        });
        for b in room.backlog.iter().skip(skip) {
            peer.send(WireMsg::Block(b.clone()));
        }
        if let Some(call) = room.call_handover() {
            peer.send(call);
        }
        room.away.remove(&member);
        if let Role::Host { peers } = &mut room.role {
            // Replaces (and so closes) the old connection if we hadn't
            // noticed it was dead.
            peers.insert(member, peer);
        }
        room.system(&ev, format!("{name} is back"));
        Ok(())
    }

    /// Put a joiner in the waiting room and ask the user. `None`: this room
    /// doesn't do that.
    pub fn ask_approval(
        &mut self,
        room_id: &RoomId,
        member: &MemberInfo,
    ) -> std::result::Result<Option<oneshot::Receiver<bool>>, String> {
        let ev = self.events.clone();
        let room = self.rooms.get_mut(room_id).ok_or("room is gone")?;
        if !room.approve {
            return Ok(None);
        }
        room.waiting.retain(|_, w| !w.answer.is_closed());
        if room.waiting.len() >= MAX_WAITING || room.waiting.contains_key(&member.name) {
            return Err("someone else is waiting at the door; try again later".into());
        }
        let (answer, rx) = oneshot::channel();
        let (name, fingerprint) = (member.name.clone(), member.id.fingerprint());
        room.system(
            &ev,
            format!("🚪 {name} [{fingerprint}] wants to join: /approve {name} or /deny {name}"),
        );
        room.waiting.insert(name.clone(), Waiting { fingerprint: fingerprint.clone(), answer });
        ev.send(IpcEvent::JoinRequest { room_id: room_id_hex(room_id), name, fingerprint });
        Ok(Some(rx))
    }

    pub fn approve(&mut self, room_id: &RoomId, name: &str, allow: bool) -> Result<String> {
        let room = self.rooms.get_mut(room_id).ok_or_else(|| anyhow!("no such room"))?;
        let w = room
            .waiting
            .remove(name)
            .ok_or_else(|| anyhow!("nobody called '{name}' is waiting"))?;
        if w.answer.send(allow).is_err() {
            bail!("{name} gave up waiting");
        }
        Ok(format!("{} {name} [{}]", if allow { "let in" } else { "turned away" }, w.fingerprint))
    }

    pub fn set_locked(&mut self, room_id: &RoomId, locked: bool) -> Result<()> {
        let ev = self.events.clone();
        let room = self.rooms.get_mut(room_id).ok_or_else(|| anyhow!("no such room"))?;
        if !room.is_host() {
            bail!("only the room host can do that");
        }
        room.locked = locked;
        room.system(&ev, if locked { "🔒 no more joins" } else { "🔓 joins are open again" });
        ev.send(IpcEvent::Room { room: room.summary() });
        Ok(())
    }

    /// Host: remove a member. The room lives on whatever its kill mode: this
    /// is a decision, not a drop.
    pub fn kick(&mut self, room_id: &RoomId, name: &str, ban: bool) -> Result<()> {
        let room = self.rooms.get_mut(room_id).ok_or_else(|| anyhow!("no such room"))?;
        if !room.is_host() {
            bail!("only the room host can do that");
        }
        if room.radio.is_some() {
            bail!("radio rooms can't remove members by hand yet");
        }
        let who = room
            .members
            .iter()
            .find(|m| m.name == name)
            .map(|m| m.id.sign_pk)
            .ok_or_else(|| anyhow!("no member called '{name}'"))?;
        if who == room.me.public().sign_pk {
            bail!("that's you; /nuke ends the room");
        }
        if ban {
            room.banned.insert(who);
        }
        if let Role::Host { peers } = &room.role {
            if let Some(p) = peers.get(&who) {
                p.send(WireMsg::Removed {
                    room_id: *room_id,
                    reason: if ban { "banned by the host" } else { "removed by the host" }.into(),
                });
            }
        }
        self.remove_member(*room_id, who);
        Ok(())
    }

    /// Host: take a member out of the room and change the key, so they can't
    /// read what comes next.
    pub fn remove_member(&mut self, room_id: RoomId, pk: [u8; 32]) {
        let ev = self.events.clone();
        let Some(room) = self.rooms.get_mut(&room_id) else { return };
        if let Role::Host { peers } = &mut room.role {
            peers.remove(&pk);
        }
        room.away.remove(&pk);
        room.call_member_gone(&ev, pk);
        let ok =
            room.host_body(&ev, Body::Leave { sign_pk: pk }).and_then(|_| room.rotate_key(&ev));
        if ok.is_err() {
            self.nuke(&room_id, "key rotation failed", true);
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
