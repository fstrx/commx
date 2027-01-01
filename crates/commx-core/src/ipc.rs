//! Client ↔ daemon protocol: newline-delimited JSON over a private unix socket.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::room::KillMode;

/// Choices for a new room beyond its kill switch.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoomOpts {
    /// Only the host can write.
    pub announce_only: bool,
    /// Messages disappear after this many seconds.
    pub ttl_secs: Option<u32>,
    /// The room destroys itself after this many seconds.
    pub max_age_secs: Option<u64>,
    /// Members may reconnect within the grace window.
    pub resume: bool,
    /// The host lets each joiner in by hand.
    pub approve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Unlock {
        passphrase: String,
    },
    AliasNew {
        name: String,
        ephemeral: bool,
        passphrase: Option<String>,
    },
    AliasUse {
        name: String,
    },
    AliasList,
    /// Forget a loaded alias; with its passphrase, delete the saved file too.
    AliasDelete {
        name: String,
        /// Needed to find the file.
        #[serde(default)]
        passphrase: Option<String>,
    },
    /// Re-encrypt a saved alias under a new passphrase.
    AliasPassphrase {
        name: String,
        old: String,
        new: String,
    },
    RoomNew {
        name: String,
        kill_mode: KillMode,
        grace_secs: u64,
        dm: bool,
        #[serde(default)]
        opts: RoomOpts,
    },
    Invite {
        room_id: String,
        /// Seconds until it expires (default 10 min).
        #[serde(default)]
        ttl_secs: Option<u64>,
        /// How many people may use it (default 1).
        #[serde(default)]
        uses: Option<u32>,
    },
    /// Host: remove a member, and with `ban` refuse their key from now on.
    Kick {
        room_id: String,
        name: String,
        #[serde(default)]
        ban: bool,
    },
    /// Host: stop (or allow again) all joins.
    Lock {
        room_id: String,
        locked: bool,
    },
    /// Host: answer someone waiting to be let in.
    Approve {
        room_id: String,
        name: String,
        allow: bool,
    },
    /// Everyone in the room: connection, last heard, what they've seen.
    Who {
        room_id: String,
    },
    /// The safety number shared with a member; `confirm` marks them verified.
    Verify {
        room_id: String,
        name: String,
        #[serde(default)]
        confirm: bool,
    },
    /// Check reachability, Tor, memory locking and the clock.
    Doctor,
    /// Create (or replace) the room's reusable, password-protected invite.
    InvitePassword {
        room_id: String,
        password: String,
    },
    InviteRevoke {
        room_id: String,
    },
    Join {
        code: String,
        /// Needed for `cx2:` invites.
        #[serde(default)]
        password: Option<String>,
    },
    Send {
        room_id: String,
        text: String,
        /// Id of the line this answers.
        #[serde(default)]
        reply_to: Option<u64>,
        #[serde(default)]
        ttl_secs: Option<u32>,
    },
    /// Toggle an emoji on a line.
    React {
        room_id: String,
        id: u64,
        emoji: String,
    },
    /// Change one of our own lines.
    Edit {
        room_id: String,
        id: u64,
        text: String,
    },
    /// Remove one of our own lines, everywhere that cooperates.
    Delete {
        room_id: String,
        id: u64,
    },
    History {
        room_id: String,
    },
    /// `None` nukes everything.
    Nuke {
        room_id: Option<String>,
    },
    SendFile {
        room_id: String,
        path: String,
        /// Don't look for hidden photo data, and send it if there is some.
        #[serde(default)]
        as_is: bool,
    },
    Files {
        room_id: String,
    },
    /// Stop sending or receiving file `no`, and drop what's here of it.
    CancelFile {
        room_id: String,
        no: u32,
    },
    /// Export a decrypted copy of file `no` to `dest` (never overwrites).
    SaveFile {
        room_id: String,
        no: u32,
        dest: String,
    },
    /// Start a call in the room, or join the one already running.
    Call {
        room_id: String,
    },
    Hangup {
        room_id: String,
    },
    /// One encoded 20 ms Opus frame from this client's microphone (hex).
    VoiceOut {
        room_id: String,
        opus: String,
    },
    /// Host: move the room onto this node's radio link (text only from then on).
    Radio {
        room_id: String,
    },
    /// Hand a raw wire message to the room's connections, skipping every local
    /// check (hostile-member tests). `hex` is an encoded `WireMsg`.
    #[cfg(debug_assertions)]
    DebugRaw {
        room_id: String,
        hex: String,
        #[serde(default)]
        times: Option<u32>,
    },
    /// Submit a message whose sealed text has any size (hostile-member tests).
    #[cfg(debug_assertions)]
    DebugSubmit {
        room_id: String,
        /// "msg", "call" or "replay".
        kind: String,
        size: usize,
    },
    /// Fault injection for containment tests. Only exists in debug builds.
    #[cfg(debug_assertions)]
    DebugFault {
        scope: String,
        room_id: Option<String>,
    },
    /// Send a file under a raw, unsanitized name (malicious-sender tests). Debug builds only.
    #[cfg(debug_assertions)]
    DebugSendFileAs {
        room_id: String,
        path: String,
        name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomSummary {
    pub room_id: String,
    pub name: String,
    pub kill_mode: KillMode,
    pub grace_secs: u64,
    pub is_dm: bool,
    pub is_host: bool,
    pub alias: String,
    pub host_fp: String,
    pub members: Vec<String>,
    /// Voice transport: "udp", "tcp", "tor", or "udp n/m" when hosting.
    #[serde(default)]
    pub link: String,
    #[serde(default)]
    pub announce_only: bool,
    #[serde(default)]
    pub ttl_secs: Option<u32>,
    #[serde(default)]
    pub locked: bool,
    /// Radio rooms: share of the hourly airtime budget left, in percent.
    #[serde(default)]
    pub airtime_left: Option<u8>,
    /// Radio rooms: seconds until the budget allows another message.
    #[serde(default)]
    pub send_wait_secs: Option<u64>,
    /// The call that's running here.
    #[serde(default)]
    pub call: Option<CallInfo>,
}

/// One row of `/who`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoInfo {
    pub name: String,
    pub fingerprint: String,
    pub host: bool,
    pub me: bool,
    pub verified: bool,
    /// "connected", "reconnecting", "slow", or "" when only the host knows.
    pub state: String,
    pub last_heard_secs: Option<u64>,
    /// Newest line they had seen when they last wrote something.
    pub seen: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub no: u32,
    pub name: String,
    pub size: u64,
    pub from: String,
    /// "sending", "receiving 40%", "ready", "sent", "failed: ..."
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallInfo {
    pub participants: Vec<String>,
    pub joined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasInfo {
    pub name: String,
    pub fingerprint: String,
    pub ephemeral: bool,
    pub active: bool,
}

/// Wiped on drop: every copy of a message's plaintext that the code holds
/// is scrubbed when it goes away.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ChatLine {
    pub from: String,
    pub text: String,
    pub ts_min: u64,
    pub mine: bool,
    pub system: bool,
    /// Block number, to reply, react, edit or delete. 0: none.
    #[serde(default)]
    pub id: u64,
    /// Who and what this answers, shortened.
    #[serde(default)]
    pub reply: Option<String>,
    #[serde(default)]
    pub edited: bool,
    /// Ready to show, e.g. `👍 2`.
    #[serde(default)]
    pub reactions: Vec<String>,
    /// Disappears after this many seconds.
    #[serde(default)]
    pub ttl_secs: Option<u32>,
}

impl ChatLine {
    pub fn new(from: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            from: from.into(),
            text: text.into(),
            ts_min: crate::now_minute(),
            mine: false,
            system: false,
            id: 0,
            reply: None,
            edited: false,
            reactions: Vec::new(),
            ttl_secs: None,
        }
    }

    pub fn system(text: impl Into<String>) -> Self {
        let mut l = Self::new("*", text);
        l.system = true;
        l
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum IpcEvent {
    Ok {
        msg: String,
    },
    Error {
        msg: String,
    },
    Status {
        alias: Option<String>,
        fingerprint: Option<String>,
        listen: String,
        power: String,
        rooms: Vec<RoomSummary>,
    },
    Aliases {
        list: Vec<AliasInfo>,
    },
    InviteCode {
        room_id: String,
        name: String,
        code: String,
        /// Browser join link, when the host serves the web client.
        #[serde(default)]
        web_link: Option<String>,
        /// SHA-256 of the web client's self-signed certificate (`--web-tls`).
        #[serde(default)]
        web_cert: Option<String>,
        /// Password invite (`cx2:`): works until the room ends or it's
        /// revoked. Otherwise, for how many people and seconds it is.
        #[serde(default)]
        reusable: bool,
        #[serde(default)]
        uses: Option<u32>,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    Room {
        room: RoomSummary,
    },
    Line {
        room_id: String,
        line: ChatLine,
    },
    /// A room's scrollback, in pages: `offset` 0 replaces what the client
    /// has, later pages append.
    History {
        room_id: String,
        lines: Vec<ChatLine>,
        #[serde(default)]
        offset: usize,
    },
    /// A line changed (edited, or a new reaction). Match it by `line.id`.
    LineChanged {
        room_id: String,
        line: ChatLine,
    },
    /// A line was deleted or ran out of time.
    LineGone {
        room_id: String,
        id: u64,
    },
    /// This client missed events: ask for `Status` and each room's `History`.
    /// What it knows of calls may be wrong until then.
    Resync,
    /// This file wasn't sent, because it may say where and when it was made.
    /// `SendFile` with `as_is` sends it anyway.
    SendAnyway {
        room_id: String,
        path: String,
        name: String,
    },
    Who {
        room_id: String,
        list: Vec<WhoInfo>,
    },
    Verify {
        room_id: String,
        name: String,
        number: String,
        verified: bool,
    },
    /// Someone is waiting to be let in (host).
    JoinRequest {
        room_id: String,
        name: String,
        fingerprint: String,
    },
    /// Results of `/doctor`: (ok, text).
    Doctor {
        checks: Vec<(bool, String)>,
    },
    Nuked {
        room_id: String,
        name: String,
        reason: String,
    },
    Files {
        room_id: String,
        list: Vec<FileInfo>,
    },
    /// Call state changed; `None` when there's no call in the room.
    Call {
        room_id: String,
        call: Option<CallInfo>,
    },
    /// Opus frame from someone in a call we've joined (hex).
    VoiceIn {
        room_id: String,
        from: String,
        seq: u64,
        opus: String,
    },
}

/// Split history into pages whose JSON stays well under a client's line limit,
/// whatever characters it's made of.
pub fn history_pages(room_id: &str, lines: Vec<ChatLine>) -> Vec<IpcEvent> {
    const PAGE_BYTES: usize = 512 * 1024;
    // Worst case, JSON writes one byte as six (`\u0001`).
    let cost = |l: &ChatLine| 200 + 6 * (l.text.len() + l.reply.as_ref().map_or(0, String::len));
    let mut pages = Vec::new();
    let (mut page, mut size, mut offset) = (Vec::new(), 0, 0);
    for l in lines {
        if size + cost(&l) > PAGE_BYTES && !page.is_empty() {
            let n = page.len();
            pages.push(IpcEvent::History {
                room_id: room_id.into(),
                lines: std::mem::take(&mut page),
                offset,
            });
            offset += n;
            size = 0;
        }
        size += cost(&l);
        page.push(l);
    }
    pages.push(IpcEvent::History { room_id: room_id.into(), lines: page, offset });
    pages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_pages_stay_small_whatever_the_text() {
        let lines: Vec<ChatLine> =
            (0..500).map(|_| ChatLine::new("a", "\"".repeat(crate::MAX_TEXT_LEN))).collect();
        let pages = history_pages("r", lines);
        let mut total = 0;
        for p in &pages {
            assert!(serde_json::to_string(p).unwrap().len() < 1024 * 1024);
            let IpcEvent::History { lines, offset, .. } = p else { panic!() };
            assert_eq!(*offset, total);
            total += lines.len();
        }
        assert_eq!(total, 500);
        assert_eq!(history_pages("r", Vec::new()).len(), 1, "an empty room still answers");
    }
}
