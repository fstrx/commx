//! The per-room "blockchain": an append-only, hash-linked, double-signed log.
//!
//! Authors sign their payload; the host assigns `seq`, links `prev_hash` and
//! signs the block. Members verify both signatures and continuity, so a host
//! can't forge, reorder or splice messages without being detected. It *can*
//! refuse to sequence one; the author notices when it never comes back (see
//! `pending`). There is no consensus or mining: the host is the sequencer, and
//! the chain lives only in RAM so a nuke erases it.
//!
//! Two more things are signed into every payload:
//! - `seen`: the chain position and head its author had when writing it. A host
//!   that shows members different histories is caught by the first message that
//!   crosses the split, and an old payload can't be sequenced a second time.
//! - the room's settings (`room_ctx`), which aren't sent: everyone signs and
//!   verifies with their own copy, so a host that told two members different
//!   kill modes breaks every signature between them.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};

use crate::crypto::Sealed;
use crate::identity::{verify, Identity};
use crate::room::{MemberInfo, RoomConfig};
use crate::{RoomId, MAX_TEXT_LEN};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Body {
    /// Ciphertext of a postcard-encoded `ChatPlain`, under the room key of `epoch`.
    Msg {
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    /// New room key, sealed to each remaining member's sign_pk/dh_pk.
    KeyRotate {
        new_epoch: u32,
        sealed: Vec<([u8; 32], Sealed)>,
    },
    Join {
        member: MemberInfo,
    },
    /// File announcement: postcard `FileMeta` sealed under the room key of `epoch`.
    File {
        file_id: [u8; 16],
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    /// Call start: postcard `voice::CallMeta` sealed under the room key of `epoch`.
    Call {
        call_id: [u8; 16],
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    Leave {
        sign_pk: [u8; 32],
    },
}

/// What a `Body::Msg` says once decrypted. `target` is the `seq` of the block
/// an action refers to plus one, as 0 means none. New variants go last: postcard numbers them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatPlain {
    Text {
        text: String,
        reply_to: Option<u64>,
        /// Ask every client to forget this message after so many seconds.
        /// Cooperative, like a nuke: it can't reach a modified client.
        ttl_secs: Option<u32>,
    },
    /// Toggle an emoji on a message.
    React {
        target: u64,
        emoji: String,
    },
    /// Authors may edit and delete only their own messages.
    Edit {
        target: u64,
        text: String,
    },
    Delete {
        target: u64,
    },
}

impl ChatPlain {
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into(), reply_to: None, ttl_secs: None }
    }
}

/// Longest reaction, in bytes (one emoji, joiners included).
pub const MAX_EMOJI_LEN: usize = 32;
/// Room for the message encoding and AEAD tag around `MAX_TEXT_LEN`.
const MAX_MSG_CT: usize = MAX_TEXT_LEN + 64;
/// A sealed `FileMeta`: a file name plus fixed-size fields.
const MAX_FILE_META_CT: usize = 2048;
/// A sealed `CallMeta`: one key.
const MAX_CALL_META_CT: usize = 128;

impl Body {
    /// Is the sealed part no bigger than an honest client makes it? The host
    /// checks this before sequencing: a payload that only just fits a frame
    /// on its own no longer fits once wrapped in a block.
    pub fn within_limits(&self) -> bool {
        match self {
            Body::Msg { ct, .. } => ct.len() <= MAX_MSG_CT,
            Body::File { ct, .. } => ct.len() <= MAX_FILE_META_CT,
            Body::Call { ct, .. } => ct.len() <= MAX_CALL_META_CT,
            // Host-authored, and bounded by `MAX_MEMBERS`.
            Body::KeyRotate { .. } | Body::Join { .. } | Body::Leave { .. } => true,
        }
    }
}

/// Plaintext 32 KiB per file chunk.
pub const FILE_CHUNK: usize = 32 * 1024;
pub const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;

/// What a room learns about a shared file. `key` encrypts its chunks and is
/// only ever kept in RAM.
#[derive(Clone, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub chunks: u32,
    pub hash: [u8; 32],
    pub key: [u8; 32],
}

impl FileMeta {
    pub fn expected_chunks(size: u64) -> u32 {
        size.div_ceil(FILE_CHUNK as u64).max(1) as u32
    }

    pub fn is_consistent(&self) -> bool {
        self.size <= MAX_FILE_SIZE && self.chunks == Self::expected_chunks(self.size)
    }
}

/// AAD for a file announcement's sealed `FileMeta`.
pub fn file_meta_aad(
    room_id: &RoomId,
    epoch: u32,
    author: &[u8; 32],
    file_id: &[u8; 16],
) -> Vec<u8> {
    let mut aad = msg_aad(room_id, epoch, author);
    aad.extend_from_slice(b"file");
    aad.extend_from_slice(file_id);
    aad
}

/// AAD for a call announcement's sealed `voice::CallMeta`.
pub fn call_meta_aad(
    room_id: &RoomId,
    epoch: u32,
    author: &[u8; 32],
    call_id: &[u8; 16],
) -> Vec<u8> {
    let mut aad = msg_aad(room_id, epoch, author);
    aad.extend_from_slice(b"call");
    aad.extend_from_slice(call_id);
    aad
}

/// AAD for a file chunk: binds it to its file and position.
pub fn chunk_aad(file_id: &[u8; 16], idx: u32) -> Vec<u8> {
    let mut aad = b"commx-chunk".to_vec();
    aad.extend_from_slice(file_id);
    aad.extend_from_slice(&idx.to_be_bytes());
    aad
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Payload {
    pub room_id: RoomId,
    pub author: [u8; 32],
    pub epoch: u32,
    pub ts_min: u64,
    /// Blocks the author had seen when writing this, and the head after them.
    pub seen_seq: u64,
    pub seen_head: [u8; 32],
    pub body: Body,
    pub author_sig: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub payload: Payload,
    pub host_sig: Vec<u8>,
}

/// Digest of a room's settings, mixed into every author signature.
pub fn room_ctx(cfg: &RoomConfig) -> [u8; 32] {
    blake3::derive_key(
        "commx room settings v1",
        &postcard::to_allocvec(cfg).expect("serialize room settings"),
    )
}

impl Payload {
    /// Write a payload on top of what `chain` has seen so far.
    pub fn new(me: &Identity, chain: &Chain, epoch: u32, body: Body) -> Self {
        let mut p = Payload {
            room_id: chain.room_id,
            author: me.public().sign_pk,
            epoch,
            ts_min: crate::now_minute(),
            seen_seq: chain.next_seq,
            seen_head: chain.head,
            body,
            author_sig: Vec::new(),
        };
        p.author_sig = me.sign(&p.signing_bytes(&chain.ctx));
        p
    }

    fn signing_bytes(&self, ctx: &[u8; 32]) -> Vec<u8> {
        postcard::to_allocvec(&(
            "commx-payload-v2",
            ctx,
            &self.room_id,
            &self.author,
            self.epoch,
            self.ts_min,
            (self.seen_seq, &self.seen_head),
            &self.body,
        ))
        .expect("serialize payload")
    }

    pub fn verify_author(&self, ctx: &[u8; 32]) -> bool {
        verify(&self.author, &self.signing_bytes(ctx), &self.author_sig)
    }
}

/// AAD for message ciphertext: binds it to room, epoch and author.
pub fn msg_aad(room_id: &RoomId, epoch: u32, author: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(52);
    aad.extend_from_slice(room_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(author);
    aad
}

impl Block {
    fn signing_bytes(seq: u64, prev_hash: &[u8; 32], payload: &Payload) -> Vec<u8> {
        postcard::to_allocvec(&("commx-block-v2", seq, prev_hash, payload))
            .expect("serialize block")
    }

    pub fn hash(&self) -> [u8; 32] {
        *blake3::hash(&postcard::to_allocvec(self).expect("serialize block")).as_bytes()
    }
}

/// How far behind the chain a payload's `seen` may be. Older ones are refused
/// as stale, which is what bounds the replay memory below.
pub const SEEN_WINDOW: usize = 1024;

/// Chain head tracking. Blocks themselves aren't kept: members only need the
/// recent heads to verify the next link and what others claim to have seen,
/// and keeping less means less to wipe.
pub struct Chain {
    pub room_id: RoomId,
    pub host_pk: [u8; 32],
    pub next_seq: u64,
    pub head: [u8; 32],
    /// See [`room_ctx`].
    pub ctx: [u8; 32],
    /// Heads we've had, newest last; the last one is `head` at `next_seq`.
    heads: VecDeque<[u8; 32]>,
    /// Author signatures sequenced within the window: none may come twice.
    used: HashSet<[u8; 32]>,
    used_order: VecDeque<[u8; 32]>,
}

impl Chain {
    pub fn genesis(room_id: RoomId, host_pk: [u8; 32], cfg: &RoomConfig) -> Self {
        Self::resume(room_id, host_pk, cfg, 0, [0; 32])
    }

    /// Resume from a head handed over at join time.
    pub fn resume(
        room_id: RoomId,
        host_pk: [u8; 32],
        cfg: &RoomConfig,
        next_seq: u64,
        head: [u8; 32],
    ) -> Self {
        Self {
            room_id,
            host_pk,
            next_seq,
            head,
            ctx: room_ctx(cfg),
            heads: VecDeque::from([head]),
            used: HashSet::new(),
            used_order: VecDeque::new(),
        }
    }

    /// The head we had when `seq` was next, if we were there and it isn't too
    /// long ago.
    pub fn head_at(&self, seq: u64) -> Option<[u8; 32]> {
        let back = usize::try_from(self.next_seq.checked_sub(seq)?).ok()?;
        let i = self.heads.len().checked_sub(1)?.checked_sub(back)?;
        self.heads.get(i).copied()
    }

    fn sig_id(p: &Payload) -> [u8; 32] {
        *blake3::hash(&p.author_sig).as_bytes()
    }

    fn advance(&mut self, block: &Block) {
        self.head = block.hash();
        self.next_seq = self.next_seq.saturating_add(1);
        self.heads.push_back(self.head);
        if self.heads.len() > SEEN_WINDOW + 1 {
            self.heads.pop_front();
        }
        let id = Self::sig_id(&block.payload);
        if self.used.insert(id) {
            self.used_order.push_back(id);
        }
        // Twice the window: a payload written just inside it can still arrive.
        if self.used_order.len() > 2 * SEEN_WINDOW {
            if let Some(old) = self.used_order.pop_front() {
                self.used.remove(&old);
            }
        }
    }

    /// Everything about a payload that doesn't depend on its contents: right
    /// room, really from its author, written on top of the history *we* have,
    /// and not sequenced before.
    pub fn check_payload(&self, p: &Payload) -> Result<()> {
        if p.room_id != self.room_id {
            bail!("payload for another room");
        }
        if !p.verify_author(&self.ctx) {
            bail!("bad author signature (or members were told different room settings)");
        }
        let Some(back) = self.next_seq.checked_sub(p.seen_seq) else {
            bail!("author claims to have seen blocks that don't exist");
        };
        if back > SEEN_WINDOW as u64 {
            bail!("stale payload");
        }
        // Before our time (we joined later): nothing to compare with.
        if let Some(i) = (self.heads.len() - 1).checked_sub(back as usize) {
            if self.heads[i] != p.seen_head {
                bail!("members were shown different histories");
            }
        }
        if self.used.contains(&Self::sig_id(p)) {
            bail!("replayed payload");
        }
        Ok(())
    }

    /// Host side: seal a payload into the next block.
    pub fn append(&mut self, host: &Identity, payload: Payload) -> Block {
        let seq = self.next_seq;
        let host_sig = host.sign(&Block::signing_bytes(seq, &self.head, &payload));
        let block = Block { seq, prev_hash: self.head, payload, host_sig };
        self.advance(&block);
        block
    }

    /// Member side: accept a block only if it extends our head exactly.
    pub fn verify_append(&mut self, block: &Block) -> Result<()> {
        // Peer-chosen counters must never overflow (that would panic or wrap).
        if self.next_seq == u64::MAX {
            bail!("sequence exhausted");
        }
        if block.payload.room_id != self.room_id {
            bail!("block for another room");
        }
        if block.seq != self.next_seq {
            bail!("sequence gap or replay: expected {}, got {}", self.next_seq, block.seq);
        }
        if block.prev_hash != self.head {
            bail!("hash link broken at seq {}", block.seq);
        }
        let bytes = Block::signing_bytes(block.seq, &block.prev_hash, &block.payload);
        if !verify(&self.host_pk, &bytes, &block.host_sig) {
            bail!("bad host signature at seq {}", block.seq);
        }
        if let Err(e) = self.check_payload(&block.payload) {
            bail!("{e} (seq {})", block.seq);
        }
        self.advance(block);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room::KillMode;

    const ID: RoomId = [7; 16];

    fn cfg() -> RoomConfig {
        RoomConfig::new("lounge", KillMode::HostOnly, 15)
    }

    fn setup() -> (Identity, Identity, Chain, Chain) {
        let host = Identity::generate("host");
        let alice = Identity::generate("alice");
        let hc = Chain::genesis(ID, host.public().sign_pk, &cfg());
        let mc = Chain::genesis(ID, host.public().sign_pk, &cfg());
        (host, alice, hc, mc)
    }

    fn msg(author: &Identity, on: &Chain, n: u8) -> Payload {
        Payload::new(author, on, 0, Body::Msg { nonce: [n; 24], ct: vec![n] })
    }

    #[test]
    fn valid_chain_verifies() {
        let (host, alice, mut hc, mut mc) = setup();
        for i in 0..5 {
            let p = msg(&alice, &mc, i);
            hc.check_payload(&p).unwrap();
            let b = hc.append(&host, p);
            mc.verify_append(&b).unwrap();
        }
        assert_eq!(hc.head, mc.head);
    }

    #[test]
    fn detects_gap_reorder_and_tamper() {
        let (host, alice, mut hc, mut mc) = setup();
        let p = msg(&alice, &hc, 0);
        let b0 = hc.append(&host, p);
        let p = msg(&alice, &hc, 1);
        let b1 = hc.append(&host, p);
        let p = msg(&alice, &hc, 2);
        let b2 = hc.append(&host, p);

        // gap: skip b0
        let mut fresh = Chain::genesis(ID, host.public().sign_pk, &cfg());
        assert!(fresh.verify_append(&b1).is_err());

        mc.verify_append(&b0).unwrap();
        // reorder: b2 before b1
        assert!(mc.verify_append(&b2).is_err());
        // replay
        assert!(mc.verify_append(&b0).is_err());

        // tampered ciphertext breaks author + host sigs
        let mut evil = b1.clone();
        evil.payload.body = Body::Msg { nonce: [9; 24], ct: vec![9] };
        assert!(mc.verify_append(&evil).is_err());

        // host forging a message "from" alice
        let mut hc2 = Chain::resume(ID, host.public().sign_pk, &cfg(), 1, b0.hash());
        let mut forged = msg(&host, &hc2, 1);
        forged.author = alice.public().sign_pk;
        let fb = hc2.append(&host, forged);
        assert!(mc.verify_append(&fb).is_err());

        mc.verify_append(&b1).unwrap();
        mc.verify_append(&b2).unwrap();
    }

    #[test]
    fn hostile_sequence_numbers_dont_panic() {
        let (host, alice, _, _) = setup();
        let at = |n| Chain::resume(ID, host.public().sign_pk, &cfg(), n, [0; 32]);
        let (mut mc, mut hc) = (at(u64::MAX), at(u64::MAX));
        let p = msg(&alice, &hc, 0);
        let b = hc.append(&host, p);
        assert!(mc.verify_append(&b).is_err());
        // Claims about positions far away on either side.
        for seen in [0, u64::MAX] {
            let mut p = msg(&alice, &at(seen), 0);
            p.seen_seq = seen;
            assert!(at(5000).check_payload(&p).is_err());
        }
    }

    #[test]
    fn rejects_foreign_host() {
        let (_host, alice, _hc, mut mc) = setup();
        let imposter = Identity::generate("imposter");
        let mut ic = Chain::genesis(ID, imposter.public().sign_pk, &cfg());
        let p = msg(&alice, &ic, 0);
        let b = ic.append(&imposter, p);
        assert!(mc.verify_append(&b).is_err());
    }

    #[test]
    fn a_host_showing_two_histories_is_caught_by_the_next_message() {
        let (host, alice, mut to_alice, mut to_bob) = setup();
        let (_, _, mut alice_view, mut bob_view) = {
            let mk = || Chain::genesis(ID, host.public().sign_pk, &cfg());
            ((), (), mk(), mk())
        };
        // Same position, different messages.
        let p = msg(&host, &to_alice, 1);
        alice_view.verify_append(&to_alice.append(&host, p)).unwrap();
        let p = msg(&host, &to_bob, 2);
        bob_view.verify_append(&to_bob.append(&host, p)).unwrap();
        // Alice writes on top of what she saw; the host passes it to Bob.
        let hers = msg(&alice, &alice_view, 3);
        let err = bob_view.verify_append(&to_bob.append(&host, hers)).unwrap_err();
        assert!(err.to_string().contains("different histories"), "{err}");
    }

    #[test]
    fn an_old_message_cannot_be_sequenced_again() {
        let (host, alice, mut hc, mut mc) = setup();
        let yes = msg(&alice, &hc, 1);
        mc.verify_append(&hc.append(&host, yes.clone())).unwrap();
        assert!(hc.check_payload(&yes).is_err(), "host refuses it");
        let err = mc.verify_append(&hc.append(&host, yes.clone())).unwrap_err();
        assert!(err.to_string().contains("replayed"), "{err}");

        // Long after, when its signature has been forgotten, it's stale.
        let (_, _, mut hc, mut mc) = setup();
        hc.host_pk = host.public().sign_pk;
        mc.host_pk = host.public().sign_pk;
        let old = msg(&alice, &hc, 1);
        for i in 0..(3 * SEEN_WINDOW) {
            let p = msg(&host, &hc, i as u8);
            mc.verify_append(&hc.append(&host, p)).unwrap();
        }
        assert!(mc
            .verify_append(&hc.append(&host, old))
            .unwrap_err()
            .to_string()
            .contains("stale"));
        assert!(mc.used.len() <= 2 * SEEN_WINDOW && mc.heads.len() <= SEEN_WINDOW + 1);
    }

    #[test]
    fn members_told_different_settings_cannot_talk() {
        let (host, alice, _, _) = setup();
        let mut lied = cfg();
        lied.kill_mode = KillMode::AnyMember;
        let hers = Chain::genesis(ID, host.public().sign_pk, &lied);
        let bobs = Chain::genesis(ID, host.public().sign_pk, &cfg());
        assert!(bobs.check_payload(&msg(&alice, &hers, 1)).is_err());
        assert!(bobs.check_payload(&msg(&alice, &bobs, 1)).is_ok());
    }

    #[test]
    fn oversized_bodies_are_out_of_limits() {
        let body = |n| Body::Msg { nonce: [0; 24], ct: vec![0; n] };
        assert!(body(MAX_TEXT_LEN + 40).within_limits());
        assert!(!body(60_000).within_limits());
        assert!(!Body::Call { call_id: [0; 16], nonce: [0; 24], ct: vec![0; 4000] }.within_limits());
    }
}
