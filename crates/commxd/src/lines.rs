//! What people say in a room: sending it, showing it, and changing it later
//! (replies, reactions, edits, deletes, messages that disappear).

use anyhow::{bail, Result};
use commx_core::chain::{msg_aad, Block, Body, ChatPlain, Payload};
use commx_core::ipc::{IpcEvent, WhoInfo};
use commx_core::pending::Kind;
use commx_core::timeline::{valid_emoji, Change, Now, Origin};
use commx_core::{room_id_hex, MAX_TEXT_LEN};
use std::time::Instant;
use zeroize::Zeroizing;

use cxn::engine::{mono_ms, Presence};

use crate::state::Room;

impl Room<'_> {
    fn open_msg(&self, p: &Payload) -> Result<ChatPlain> {
        let Body::Msg { nonce, ct } = &p.body else { bail!("not a message") };
        let plain =
            self.net.decrypt(p.epoch, nonce, ct, &msg_aad(&p.room_id, p.epoch, &p.author))?;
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
    pub fn apply_msg(&mut self, block: &Block, name: String, mine: bool) -> Result<()> {
        let p = &block.payload;
        let msg = self.open_msg(p)?;
        let o = Origin { author: p.author, name, mine, seq: block.seq, ts_min: p.ts_min };
        let now = Now { mono_ms: mono_ms(Instant::now()), minute: commx_core::now_minute() };
        let changes = self.chat.lines.apply(o, msg, self.net.config().ttl_secs, now);
        self.show(changes);
        Ok(())
    }

    fn show(&mut self, changes: Vec<Change>) {
        for c in changes {
            let room_id = room_id_hex(&self.net.id());
            self.ev.send(match c {
                Change::New(line) => IpcEvent::Line { room_id, line },
                Change::Edited(line) => IpcEvent::LineChanged { room_id, line },
                Change::Gone(id) => IpcEvent::LineGone { room_id, id },
            });
        }
    }

    /// Remove lines whose time is up.
    pub fn expire_lines(&mut self, now: Instant) {
        let gone = self.chat.lines.expire(mono_ms(now));
        self.show(gone);
    }

    pub fn send_text(
        &mut self,
        text: &str,
        reply_to: Option<u64>,
        ttl_secs: Option<u32>,
    ) -> Result<()> {
        if text.trim().is_empty() {
            bail!("empty message");
        }
        // Shown once it's on the air.
        if let Some(r) = &mut self.chat.radio {
            if reply_to.is_some() || ttl_secs.is_some() {
                bail!("radio rooms carry plain text only");
            }
            return r.send_text(text);
        }
        if text.len() > MAX_TEXT_LEN {
            bail!("message too long (max {MAX_TEXT_LEN} bytes)");
        }
        if reply_to.is_some_and(|id| self.chat.lines.author_of(id).is_none()) {
            bail!("that message is gone");
        }
        self.send_chat(&ChatPlain::Text { text: text.to_string(), reply_to, ttl_secs })
    }

    pub fn react(&mut self, target: u64, emoji: &str) -> Result<()> {
        if !valid_emoji(emoji) {
            bail!("that isn't one emoji");
        }
        if self.chat.lines.author_of(target).is_none() {
            bail!("no such message");
        }
        self.send_chat(&ChatPlain::React { target, emoji: emoji.to_string() })
    }

    fn own_line(&self, target: u64) -> Result<()> {
        match self.chat.lines.author_of(target) {
            Some(a) if a == self.net.my_pk() => Ok(()),
            Some(_) => bail!("that isn't your message"),
            None => bail!("no such message"),
        }
    }

    pub fn edit(&mut self, target: u64, text: &str) -> Result<()> {
        self.own_line(target)?;
        if text.trim().is_empty() || text.len() > MAX_TEXT_LEN {
            bail!("an edit needs 1 to {MAX_TEXT_LEN} bytes of text (/delete removes a message)");
        }
        self.send_chat(&ChatPlain::Edit { target, text: text.to_string() })
    }

    pub fn delete(&mut self, target: u64) -> Result<()> {
        self.own_line(target)?;
        self.send_chat(&ChatPlain::Delete { target })
    }

    fn send_chat(&mut self, msg: &ChatPlain) -> Result<()> {
        if self.chat.radio.is_some() {
            bail!("radio rooms carry plain text only");
        }
        self.net.can_write()?;
        let plain = Zeroizing::new(postcard::to_allocvec(msg)?);
        let aad = msg_aad(&self.net.id(), self.net.epoch(), &self.net.my_pk());
        let (nonce, ct) = self.net.encrypt(&plain, &aad)?;
        // Shown when it comes back in a block, so everyone sees one order.
        self.net.post(Kind::Message, Body::Msg { nonce, ct })?;
        Ok(())
    }

    /// Submit what an honest client never would (hostile-member tests).
    #[cfg(debug_assertions)]
    pub fn debug_submit(&mut self, kind: &str, size: usize) -> Result<()> {
        let me = self.net.my_pk();
        let body = match kind {
            "msg" => {
                let plain = postcard::to_allocvec(&ChatPlain::text("x".repeat(size)))?;
                let aad = msg_aad(&self.net.id(), self.net.epoch(), &me);
                let (nonce, ct) = self.net.encrypt(&plain, &aad)?;
                Body::Msg { nonce, ct }
            }
            "call" => {
                use commx_core::chain::call_meta_aad;
                let call_id = [size as u8; 16];
                let meta = commx_core::voice::CallMeta { key: [1; 32] };
                let plain = postcard::to_allocvec(&meta)?;
                let aad = call_meta_aad(&self.net.id(), self.net.epoch(), &me, &call_id);
                let (nonce, ct) = self.net.encrypt(&plain, &aad)?;
                Body::Call { call_id, nonce, ct }
            }
            "replay" => {
                return self.net.debug_replay();
            }
            _ => bail!("unknown kind"),
        };
        self.net.debug_submit(body);
        Ok(())
    }

    /// `/who`. Only the host knows who's connected; members see what they can.
    pub fn who(&self) -> Vec<WhoInfo> {
        let me = self.net.my_pk();
        let host = self.net.host().id.sign_pk;
        self.net
            .members()
            .iter()
            .map(|m| {
                let pk = m.id.sign_pk;
                let (state, last_heard_secs) = match self.net.presence(&pk) {
                    _ if pk == me => ("connected", None),
                    Some((how, heard)) => {
                        let state = match how {
                            Presence::Connected => "connected",
                            Presence::Slow => "slow",
                            Presence::Away => "reconnecting",
                        };
                        (state, Some(heard.as_secs()))
                    }
                    None => ("", None),
                };
                WhoInfo {
                    name: m.name.clone(),
                    fingerprint: m.id.fingerprint(),
                    host: pk == host,
                    me: pk == me,
                    verified: self.chat.verified.contains(&pk),
                    state: state.into(),
                    last_heard_secs,
                    seen: self.net.seen_by(&pk),
                }
            })
            .collect()
    }
}
