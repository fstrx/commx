//! Node-to-node messages, carried inside an authenticated Noise channel.
//!
//! The Noise static keys are per-run node keys, not alias keys, so one listener
//! can host rooms for several aliases without linking them. Alias identity is
//! proven by signing the Noise handshake hash, which binds the proof to this
//! exact channel and defeats relay/MITM.

use serde::{Deserialize, Serialize};

use crate::chain::{Block, Payload};
use crate::crypto::Sealed;
use crate::identity::verify;
use crate::room::{MemberInfo, RoomConfig};
use crate::RoomId;

/// What an end of a connection speaks, exchanged while joining. A changed
/// handshake or chain format still needs a new `NOISE_PROLOGUE`; additions
/// that older peers can do without get a feature bit instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caps {
    pub proto: u16,
    pub features: u64,
}

pub const PROTO: u16 = 4;

/// Feature bit: carries or answers tunnels (CXN.md §5).
pub const TUNNELS: u64 = 1;
/// Feature bit: and datagrams (CXN.md §6.1).
pub const DATAGRAMS: u64 = 2;
/// Feature bit: and can connect to someone who connects to it at the same
/// moment (CXN.md §5.6).
pub const KNOCKS: u64 = 4;

impl Caps {
    /// What every commx speaks. Features come on top.
    pub const OURS: Caps = Caps { proto: PROTO, features: 0 };

    /// Features both ends have.
    pub fn common(self, other: Caps) -> u64 {
        self.features & other.features
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WireMsg {
    JoinReq {
        caps: Caps,
        room_id: RoomId,
        token: [u8; 16],
        member: MemberInfo,
        /// Signature over `channel_binding(handshake_hash)`.
        sig: Vec<u8>,
    },
    JoinOk {
        caps: Caps,
        cfg: RoomConfig,
        host: MemberInfo,
        host_sig: Vec<u8>,
        epoch: u32,
        sealed_key: Sealed,
        members: Vec<MemberInfo>,
        next_seq: u64,
        head: [u8; 32],
    },
    JoinDenied {
        reason: String,
    },
    /// Member → host: please sequence this payload.
    Submit(Payload),
    /// Host → members: a sequenced, signed block.
    Block(Block),
    Heartbeat,
    /// Encrypted file chunk (bulk lane). Relayed by the host, never chained:
    /// its file's signed announcement carries the hash that authenticates it.
    FileChunk {
        room_id: RoomId,
        file_id: [u8; 16],
        idx: u32,
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    /// Call roster change. Member → host: about itself. Host → all: anyone.
    CallPresence {
        room_id: RoomId,
        call_id: [u8; 16],
        member: [u8; 32],
        joined: bool,
    },
    /// One sealed 20 ms voice frame (media lane: dropped, never queued, when late).
    Voice {
        room_id: RoomId,
        call_id: [u8; 16],
        from: [u8; 32],
        seq: u64,
        nonce: [u8; 24],
        ct: Vec<u8>,
    },
    /// Host → members: destroy this room now.
    Nuke {
        room_id: RoomId,
        sig: Vec<u8>,
    },
    /// Member → host: I'm leaving.
    Leave {
        room_id: RoomId,
    },
    // Password invites (`cx2:`). New variants go last: postcard numbers them.
    /// Member → host, first message: prove you're the invite's host before I
    /// show you anything derived from the password.
    JoinHello {
        room_id: RoomId,
        token: [u8; 16],
    },
    /// Host → member: alias signature over `channel_binding(hash, "host")`.
    HostProof {
        host: MemberInfo,
        sig: Vec<u8>,
    },
    /// Member → host, after checking `HostProof`.
    JoinReqPw {
        caps: Caps,
        room_id: RoomId,
        token: [u8; 16],
        member: MemberInfo,
        sig: Vec<u8>,
        /// `invite::password_proof` for this channel.
        proof: [u8; 32],
    },
    /// Host → each member: the room continues on the radio profile (SPEC §18)
    /// from chain head `head`, its key chain starting at unix hour `hour`.
    /// `pair_key` is this member's key with the host, fresh per member and
    /// secret: it isn't covered by `sig`, the channel authenticates it.
    /// `sig` signs `radio_go_bytes`.
    RadioGo {
        room_id: RoomId,
        head: [u8; 32],
        grace_secs: u64,
        hour: u32,
        pair_key: [u8; 32],
        sig: Vec<u8>,
    },
    /// Host → member: your submission with this signature won't be sequenced,
    /// and why. (A host that lies by staying silent is still caught, see
    /// `pending`.)
    Refused {
        author_sig: Vec<u8>,
        reason: String,
    },
    /// Host → member: you've been removed from the room.
    Removed {
        room_id: RoomId,
        reason: String,
    },
    /// Host → someone who just joined (or came back): a call is running, and
    /// this is how to join it. `ct` is its `CallMeta`, sealed under the
    /// current room key with the host as author.
    CallInfo {
        call_id: [u8; 16],
        epoch: u32,
        nonce: [u8; 24],
        ct: Vec<u8>,
        participants: Vec<[u8; 32]>,
    },
    /// Host → joiner: the invite is fine, a person has to let you in.
    JoinWait,
    /// Member → host, first message on a new connection: my old one broke and
    /// the room allows coming back. `sig` signs `resume_bytes`.
    Resume {
        room_id: RoomId,
        member: [u8; 32],
        next_seq: u64,
        sig: Vec<u8>,
    },
    /// Host → member: welcome back; the blocks you missed follow. `host_sig`
    /// signs `channel_binding(hash, "host")`.
    ResumeOk {
        host_sig: Vec<u8>,
    },
    // Tunnels between two members (CXN.md §5), only ever sent to an end that
    // has the `TUNNELS` feature: others can't decode them. `peer` is the
    // member at the far end: where it goes on the way to the host, where it's
    // from on the way back.
    TunnelOpen {
        room_id: RoomId,
        tunnel: [u8; 16],
        peer: [u8; 32],
        data: Vec<u8>,
    },
    TunnelData {
        room_id: RoomId,
        tunnel: [u8; 16],
        peer: [u8; 32],
        data: Vec<u8>,
    },
    /// Host → member: that much of what you sent has moved on.
    TunnelCredit {
        room_id: RoomId,
        tunnel: [u8; 16],
        peer: [u8; 32],
        bytes: u32,
    },
    TunnelClose {
        room_id: RoomId,
        tunnel: [u8; 16],
        peer: [u8; 32],
        reason: u8,
    },
    /// First on a direct link between two members (CXN.md §5.5): one of them
    /// was told this ticket by the other. It says nothing about the network,
    /// since who is at the other end isn't proven yet.
    DirectHello {
        ticket: [u8; 16],
    },
    /// Sent once, and not worth having after a while (CXN.md §6.1). Only to a
    /// peer with the `DATAGRAMS` feature. `peer` as above; `life` is how long
    /// it may wait anywhere, readable for whoever passes it on.
    TunnelDgram {
        room_id: RoomId,
        tunnel: [u8; 16],
        peer: [u8; 32],
        life: u8,
        data: Vec<u8>,
    },
    /// Host → member with the `KNOCKS` feature: the public address you seem to
    /// have. The only one who can tell without asking a stranger.
    SeenAt {
        ip: std::net::Ipv4Addr,
    },
}

/// What a returning member signs: this channel, this room, this position.
pub fn resume_bytes(handshake_hash: &[u8], room_id: &RoomId, next_seq: u64) -> Vec<u8> {
    let mut v = channel_binding(handshake_hash, "resume");
    v.extend_from_slice(room_id);
    v.extend_from_slice(&next_seq.to_be_bytes());
    v
}

/// Noise prologue. Peers speaking a different channel version fail the
/// handshake outright instead of breaking later. v3: hybrid X25519 + ML-KEM-768.
/// v4: payloads sign the room settings and what their author had seen.
pub const NOISE_PROLOGUE: &[u8] = b"commx-noise-v4";

/// Largest encoded message one frame can carry (Noise limit minus the tag).
pub const MAX_PLAIN: usize = 65_535 - 16;

/// Each direction re-keys its Noise cipher (Noise §11.3) after this many
/// frames, so a key taken from a running node opens at most the last few
/// frames of recorded traffic. Heartbeats alone get there in ~5 minutes.
pub const REKEY_EVERY: u64 = 64;

/// Bytes of fresh randomness each side puts in its encrypted handshake payload.
pub const HANDSHAKE_SECRET_LEN: usize = 32;

/// Handshake payloads (SPEC §7.1):
/// message 1 = ML-KEM-768 public key (cleartext, bound into the transcript);
/// message 2 = 32 random bytes + ML-KEM ciphertext (encrypted);
/// message 3 = 32 random bytes (encrypted).
/// Keys come from `pq::channel_keys`.
pub const HANDSHAKE_MSG1_PAYLOAD: usize = crate::pq::KEM_PK_LEN;
pub const HANDSHAKE_MSG2_PAYLOAD: usize = HANDSHAKE_SECRET_LEN + crate::pq::KEM_CT_LEN;
pub const HANDSHAKE_MSG3_PAYLOAD: usize = HANDSHAKE_SECRET_LEN;

pub fn channel_binding(handshake_hash: &[u8], role: &str) -> Vec<u8> {
    let mut v = b"commx-chan-v1:".to_vec();
    v.extend_from_slice(role.as_bytes());
    v.push(b':');
    v.extend_from_slice(handshake_hash);
    v
}

pub fn nuke_bytes(room_id: &RoomId) -> Vec<u8> {
    let mut v = b"commx-nuke-v1:".to_vec();
    v.extend_from_slice(room_id);
    v
}

pub fn radio_go_bytes(room_id: &RoomId, head: &[u8; 32], grace_secs: u64, hour: u32) -> Vec<u8> {
    let mut v = b"commx-radio-go-v1:".to_vec();
    v.extend_from_slice(room_id);
    v.extend_from_slice(head);
    v.extend_from_slice(&grace_secs.to_be_bytes());
    v.extend_from_slice(&hour.to_be_bytes());
    v
}

pub fn verify_nuke(host_pk: &[u8; 32], room_id: &RoomId, sig: &[u8]) -> bool {
    verify(host_pk, &nuke_bytes(room_id), sig)
}

pub fn encode(msg: &WireMsg) -> Vec<u8> {
    postcard::to_allocvec(msg).expect("serialize wire msg")
}

/// Encrypted frame size for a `len`-byte message: at least 256, then
/// powers of two up to 4 KiB, then whole 4 KiB steps. Someone watching the
/// link (a mesh, a LAN, an ISP) sees one of a few sizes instead of each
/// message's exact length. Never more than `max`.
pub fn padded_len(len: usize, max: usize) -> usize {
    const MIN: usize = 256;
    const STEP: usize = 4096;
    let p = if len <= MIN {
        MIN
    } else if len <= STEP {
        len.next_power_of_two()
    } else {
        len.div_ceil(STEP) * STEP
    };
    p.min(max).max(len)
}

/// Zero-pad an encoded message to `padded_len`, in place. Decoders ignore
/// the padding: postcard stops at the end of the message, so peers that
/// don't pad (and peers that don't expect it) interoperate.
pub fn pad(encoded: &mut Vec<u8>, max: usize) {
    let n = padded_len(encoded.len(), max);
    encoded.resize(n, 0);
}

pub fn decode(bytes: &[u8]) -> anyhow::Result<WireMsg> {
    Ok(postcard::from_bytes(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn padded(msg: &WireMsg) -> Vec<u8> {
        let mut v = encode(msg);
        pad(&mut v, 65519);
        v
    }

    #[test]
    fn padding_hides_lengths_and_decodes() {
        let short = WireMsg::Heartbeat;
        let long = WireMsg::JoinDenied { reason: "x".repeat(300) };
        assert_eq!(padded(&short).len(), 256);
        assert_eq!(padded(&WireMsg::JoinDenied { reason: "hi".into() }).len(), 256);
        assert_eq!(padded(&long).len(), 512);
        assert!(matches!(decode(&padded(&short)).unwrap(), WireMsg::Heartbeat));
        match decode(&padded(&long)).unwrap() {
            WireMsg::JoinDenied { reason } => assert_eq!(reason.len(), 300),
            _ => panic!(),
        }
        assert_eq!(padded_len(5000, 65519), 8192);
        assert_eq!(padded_len(33_000, 65519), 36_864);
        assert_eq!(padded_len(65_000, 65519), 65_519);
    }
}
