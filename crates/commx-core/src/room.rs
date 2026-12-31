use serde::{Deserialize, Serialize};

use crate::identity::PublicIdentity;

pub const DEFAULT_GRACE_SECS: u64 = 15;
pub const MIN_GRACE_SECS: u64 = 2;
/// Longest grace window a member accepts from a host over IP: past this a kill
/// switch isn't one.
pub const MAX_GRACE_SECS: u64 = 60 * 60;
/// Same, for a room on the radio.
pub const MAX_RADIO_GRACE_SECS: u64 = 24 * 60 * 60;
/// Most members in a room, host included. Keeps a key rotation (one sealed key
/// per member) inside a single frame, and a radio index inside a byte.
pub const MAX_MEMBERS: usize = 255;

/// What happens to a room when a node drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KillMode {
    /// Host drop nukes the room. A member drop removes it and rotates the key.
    HostOnly,
    /// Any node dropping nukes the room for everyone.
    AnyMember,
}

impl KillMode {
    pub fn label(self) -> &'static str {
        match self {
            KillMode::HostOnly => "host-only",
            KillMode::AnyMember => "any-member",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoomConfig {
    pub name: String,
    pub kill_mode: KillMode,
    pub grace_secs: u64,
    pub is_dm: bool,
    /// Only the host may write (an announcement room).
    pub announce_only: bool,
    /// Messages disappear this long after they arrive, unless they ask for less.
    pub ttl_secs: Option<u32>,
    /// The host destroys the room this long after creating it.
    pub max_age_secs: Option<u64>,
    /// A member whose connection breaks may come back within the grace window.
    /// Off by default: then a broken connection counts as a drop at once.
    pub resume: bool,
}

impl RoomConfig {
    pub fn new(name: &str, kill_mode: KillMode, grace_secs: u64) -> Self {
        Self {
            name: name.to_string(),
            kill_mode,
            grace_secs,
            is_dm: false,
            announce_only: false,
            ttl_secs: None,
            max_age_secs: None,
            resume: false,
        }
    }

    /// Heartbeat often enough that a live peer can't miss the grace window.
    pub fn heartbeat_secs(&self) -> u64 {
        (self.grace_secs / 3).clamp(1, 5)
    }

    /// A connection that's been silent for longer than this is as good as
    /// broken: the network at one end may be gone without anyone saying so. In
    /// a room with `resume` that leaves the rest of the grace window to come
    /// back. (If it's too short for that, this is longer than the window.)
    pub fn silence_secs(&self) -> u64 {
        (self.grace_secs / 4).clamp(2 * self.heartbeat_secs() + 1, 30)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInfo {
    pub name: String,
    pub id: PublicIdentity,
}
