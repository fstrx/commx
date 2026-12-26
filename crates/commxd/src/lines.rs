//! What people say in a room: sending it, showing it, and changing it later
//! (replies, reactions, edits, deletes, messages that disappear).

use anyhow::{anyhow, bail, Result};
use commx_core::chain::{msg_aad, Block, Body, ChatPlain, Payload};
use commx_core::ipc::{IpcEvent, WhoInfo};
use commx_core::pending::Kind;
use commx_core::text::clean;
use commx_core::timeline::{valid_emoji, Change, Now, Origin};
use commx_core::{room_id_hex, MAX_TEXT_LEN};
use std::time::Instant;
use zeroize::Zeroizing;

use crate::state::{mono_ms, Events, Peer, Role, Room};

impl Room {
    fn open_msg(&self, p: &Payload) -> Result<ChatPlain> {
        let Body::Msg { nonce, ct } = &p.body else { bail!("not a message") };
        let key =
            self.keys.get(&p.epoch).ok_or_else(|| anyhow!("unknown key epoch {}", p.epoch))?;
        let plain = key.decrypt(nonce, ct, &msg_aad(&self.id, p.epoch, &p.author))?;
        Ok(postcard::from_bytes(&plain)?)
    }

    /// Host: would every member be able to read this, and is it theirs to say?
    pub fn check_msg(&self, p: &Payload) -> std::result::Result<(), &'static str> {
        let msg = self.open_msg(p).map_err(|_| "the host couldn't read it")?;
        match msg {
            ChatPlain::Text { text, .. } | ChatPlain::Edit { text, .. }
                if text.len() > MAX_TEXT_LEN =>
            {
                Err("too long")
            }
            _ => Ok(()),
        }
    }

    /// A message block that's already part of the chain.
    pub fn apply_msg(&mut self, ev: &Events, block: &Block, mine: bool) -> Result<()> {
        let p = &block.payload;
        let name = self.name_of(&p.author).ok_or_else(|| anyhow!("message from non-member"))?;
        let msg = self.open_msg(p)?;
        let o = Origin { author: p.author, name, mine, seq: block.seq, ts_min: p.ts_min };
        let now = Now { mono_ms: mono_ms(Instant::now()), minute: commx_core::now_minute() };
        let changes = self.lines.apply(o, msg, self.cfg.ttl_secs, now);
        self.show(ev, changes);
        Ok(())
    }

    fn show(&mut self, ev: &Events, changes: Vec<Change>) {
        for c in changes {
            let room_id = room_id_hex(&self.id);
            ev.send(match c {
                Change::New(line) => IpcEvent::Line { room_id, line },
                Change::Edited(line) => IpcEvent::LineChanged { room_id, line },
                Change::Gone(id) => IpcEvent::LineGone { room_id, id },
            });
        }
    }

    /// Remove lines whose time is up.
    pub fn expire_lines(&mut self, ev: &Events, now: Instant) {
        let gone = self.lines.expire(mono_ms(now));
        self.show(ev, gone);
    }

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

    pub fn send_text(
        &mut self,
        ev: &Events,
        text: &str,
        reply_to: Option<u64>,
        ttl_secs: Option<u32>,
    ) -> Result<()> {
        if text.trim().is_empty() {
            bail!("empty message");
        }
        // Shown once it's on the air.
        if let Some(r) = &mut self.radio {
            if reply_to.is_some() || ttl_secs.is_some() {
                bail!("radio rooms carry plain text only");
            }
            return r.send_text(text);
        }
        if text.len() > MAX_TEXT_LEN {
            bail!("message too long (max {MAX_TEXT_LEN} bytes)");
        }
        if reply_to.is_some_and(|id| self.lines.author_of(id).is_none()) {
            bail!("that message is gone");
        }
        self.send_chat(ev, &ChatPlain::Text { text: text.to_string(), reply_to, ttl_secs })
    }

    pub fn react(&mut self, ev: &Events, target: u64, emoji: &str) -> Result<()> {
        if !valid_emoji(emoji) {
            bail!("that isn't one emoji");
        }
        if self.lines.author_of(target).is_none() {
            bail!("no such message");
        }
        self.send_chat(ev, &ChatPlain::React { target, emoji: emoji.to_string() })
    }

    fn own_line(&self, target: u64) -> Result<()> {
        match self.lines.author_of(target) {
            Some(a) if a == self.me.public().sign_pk => Ok(()),
            Some(_) => bail!("that isn't your message"),
            None => bail!("no such message"),
        }
    }

    pub fn edit(&mut self, ev: &Events, target: u64, text: &str) -> Result<()> {
        self.own_line(target)?;
        if text.trim().is_empty() || text.len() > MAX_TEXT_LEN {
            bail!("an edit needs 1 to {MAX_TEXT_LEN} bytes of text (/delete removes a message)");
        }
        self.send_chat(ev, &ChatPlain::Edit { target, text: text.to_string() })
    }

    pub fn delete(&mut self, ev: &Events, target: u64) -> Result<()> {
        self.own_line(target)?;
        self.send_chat(ev, &ChatPlain::Delete { target })
    }

    fn send_chat(&mut self, ev: &Events, msg: &ChatPlain) -> Result<()> {
        if self.radio.is_some() {
            bail!("radio rooms carry plain text only");
        }
        self.can_write()?;
        let plain = Zeroizing::new(postcard::to_allocvec(msg)?);
        let key = self.keys.get(&self.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let me_pk = self.me.public().sign_pk;
        let (nonce, ct) = key.encrypt(&plain, &msg_aad(&self.id, self.epoch, &me_pk))?;
        let payload = Payload::new(&self.me, &self.chain, self.epoch, Body::Msg { nonce, ct });
        match &self.role {
            Role::Host { .. } => self.publish(ev, payload),
            // Shown when the host's block comes back, so everyone sees one order.
            Role::Member { .. } => {
                self.submit(Kind::Message, payload);
                Ok(())
            }
        }
    }

    /// Submit what an honest client never would (hostile-member tests).
    #[cfg(debug_assertions)]
    pub fn debug_submit(&mut self, kind: &str, size: usize) -> Result<()> {
        let key = self.keys.get(&self.epoch).ok_or_else(|| anyhow!("no room key"))?;
        let me = self.me.public().sign_pk;
        let body = match kind {
            "msg" => {
                let plain = postcard::to_allocvec(&ChatPlain::text("x".repeat(size)))?;
                let (nonce, ct) = key.encrypt(&plain, &msg_aad(&self.id, self.epoch, &me))?;
                Body::Msg { nonce, ct }
            }
            "call" => {
                use commx_core::chain::call_meta_aad;
                let call_id = [size as u8; 16];
                let meta = commx_core::voice::CallMeta { key: [1; 32] };
                let plain = postcard::to_allocvec(&meta)?;
                let aad = call_meta_aad(&self.id, self.epoch, &me, &call_id);
                let (nonce, ct) = key.encrypt(&plain, &aad)?;
                Body::Call { call_id, nonce, ct }
            }
            "replay" => {
                let p = self.last_submit.clone().ok_or_else(|| anyhow!("nothing sent yet"))?;
                self.submit(Kind::Message, p);
                return Ok(());
            }
            _ => bail!("unknown kind"),
        };
        let payload = Payload::new(&self.me, &self.chain, self.epoch, body);
        self.submit(Kind::Message, payload);
        Ok(())
    }

    /// `/who`. Only the host knows who's connected; members see what they can.
    pub fn who(&self) -> Vec<WhoInfo> {
        let me = self.me.public().sign_pk;
        let host = self.host.id.sign_pk;
        let now = Instant::now();
        let conn = |p: &Peer| {
            let state = if p.overflowed() { "slow" } else { "connected" };
            (state.to_string(), Some(now.duration_since(p.last_seen).as_secs()))
        };
        self.members
            .iter()
            .map(|m| {
                let pk = m.id.sign_pk;
                let (state, last_heard_secs) = match &self.role {
                    _ if pk == me => ("connected".into(), None),
                    Role::Host { peers } => match (peers.get(&pk), self.away.get(&pk)) {
                        (Some(p), _) => conn(p),
                        (None, Some(t)) => {
                            ("reconnecting".into(), Some(now.duration_since(*t).as_secs()))
                        }
                        _ => (String::new(), None),
                    },
                    Role::Member { host: p } if pk == host => conn(p),
                    Role::Member { .. } => (String::new(), None),
                };
                WhoInfo {
                    name: m.name.clone(),
                    fingerprint: m.id.fingerprint(),
                    host: pk == host,
                    me: pk == me,
                    verified: self.verified.contains(&pk),
                    state: clean(&state),
                    last_heard_secs,
                    seen: self.seen_by.get(&pk).copied(),
                }
            })
            .collect()
    }
}
