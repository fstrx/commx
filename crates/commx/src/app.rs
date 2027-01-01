//! Client state: mirrors what the daemon tells us. Holds nothing the daemon
//! doesn't already have, and forgets a room's lines the moment it's nuked.

use crate::input::Input;
use crate::text::fuzzy;
use crate::voice::{Cue, DeviceChoice, Quality};
use commx_core::ipc::{CallInfo, ChatLine, FileInfo, IpcEvent, IpcRequest, RoomOpts, RoomSummary};
use commx_core::photo;
use commx_core::secmem::SealedLog;
use commx_core::text::human_secs;
use commx_core::MAX_TEXT_LEN;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// After a key release, stay open this long in case it's an auto-repeat
/// release/press pair rather than the user letting go.
const RELEASE_GRACE: Duration = Duration::from_millis(150);
/// If a terminal that does report releases loses one. A key that's really
/// held repeats, which starts this again.
const LONGEST_HOLD: Duration = Duration::from_secs(60);
/// Without release events, stay open this long after the last press/repeat.
/// Must exceed the OS key-repeat delay (macOS default ≈ 500 ms).
const NO_RELEASE_HOLD: Duration = Duration::from_millis(700);

const HISTORY: usize = 500;
/// The panic key has to be pressed twice within this.
const PANIC_WINDOW: Duration = Duration::from_millis(1500);
const MIN_PIN: usize = 4;

use crate::commands::{self, Command};

pub fn human_size(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} B"),
    }
}

/// `~/x` → absolute path; the daemon doesn't know about `~`.
pub fn expand_path(p: &str) -> String {
    let home = directories::UserDirs::new().map(|u| u.home_dir().to_path_buf());
    match (p.strip_prefix("~/").or(if p == "~" { Some("") } else { None }), home) {
        (Some(rest), Some(h)) => h.join(rest).to_string_lossy().into_owned(),
        _ => std::path::absolute(p)
            .map(|a| a.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_string()),
    }
}

fn default_download_dir() -> String {
    directories::UserDirs::new()
        .and_then(|u| {
            u.download_dir().map(|d| d.to_path_buf()).or_else(|| Some(u.home_dir().to_path_buf()))
        })
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".into())
}

enum CmdKind {
    Mic,
    Other,
}

/// Author tag for lines only this client shows (invite codes, file lists).
pub const LOCAL: &str = "~";

pub enum Secret {
    Unlock,
    NewAlias(String),
    /// New reusable invite for this room.
    InvitePassword(String),
    /// Joining a `cx2:` invite.
    JoinPassword(String),
    AliasDelete(String),
    /// Changing a passphrase: the old one, then the new one.
    AliasOld(String),
    AliasNew {
        name: String,
        old: String,
    },
    /// PIN for `/hide`.
    NewPin,
}

/// Things only the main loop can do.
#[derive(Debug, PartialEq)]
pub enum Effect {
    /// Bell and a notification. Never says what was written, or by whom.
    Alert,
    Copy {
        text: String,
        clear_later: bool,
    },
    Mouse(bool),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Notify {
    Off,
    Mentions,
    All,
}

#[derive(Default, Clone, Copy)]
pub struct Unread {
    pub count: usize,
    pub mention: bool,
}

/// A file's progress between two looks at it.
struct Speed {
    at: Instant,
    pct: u64,
    per_sec: u64,
}

#[derive(Default)]
pub struct Status {
    pub alias: Option<String>,
    pub fingerprint: Option<String>,
    pub listen: String,
    pub power: String,
}

pub struct Notice {
    pub text: String,
    pub error: bool,
}

pub struct App {
    pub rooms: Vec<RoomSummary>,
    /// 0 is the home pane; rooms start at 1.
    pub sel: usize,
    /// Per-room history, encrypted in RAM; decrypted only for drawing.
    pub lines: HashMap<String, SealedLog>,
    pub home: Vec<(String, bool)>,
    pub unread: HashMap<String, Unread>,
    /// In the open room: how many lines arrived while we were away.
    pub fresh: usize,
    pub input: Input,
    pub secret: Option<Secret>,
    pub status: Status,
    pub notice: Option<Notice>,
    pub scroll: usize,
    pub quit: bool,
    /// Call state per room, as reported by the daemon.
    pub calls: HashMap<String, CallInfo>,
    /// The room where someone typed /call in this window. Being in a call
    /// isn't enough to open the microphone: another window may have joined.
    mic_in: Option<String>,
    /// We missed events, and don't know yet how things are.
    resyncing: bool,
    pub muted: bool,
    /// Push-to-talk mode, and whether the talk key is currently down.
    pub ptt: bool,
    pub talking: bool,
    /// Push-to-talk stays open until this instant; every press/repeat of the
    /// talk key pushes it forward, a release pulls it in. See `ptt_key`.
    talk_until: Option<Instant>,
    /// Terminal reports key releases (hold-to-talk); otherwise Space toggles.
    pub release_keys: bool,
    /// Local loopback test is running.
    pub echo: bool,
    pub devices: DeviceChoice,
    /// Last /devices listing, for resolving `/mic 2`.
    device_lists: (Vec<String>, Vec<String>),
    /// Live meters from the audio engine.
    pub mic_level: f32,
    pub speaking: Vec<String>,
    pub quality: Vec<Quality>,
    /// Playback volume per person; 1.0 is as sent.
    pub volumes: HashMap<String, f32>,
    pub cues: Vec<Cue>,
    pub effects: Vec<Effect>,
    pub notify_on: Notify,
    /// The terminal window has the keyboard.
    pub focused: bool,
    pub show_ids: bool,
    pub find: Option<String>,
    pub mouse: bool,
    /// `/files` panel, and what we know about each room's files.
    pub show_files: bool,
    pub files: HashMap<String, Vec<FileInfo>>,
    speeds: HashMap<(String, u32), Speed>,
    /// Newest invite per room, for `/qr` and `/copy`.
    invites: HashMap<String, String>,
    pub qr: Option<String>,
    /// Covering the screen: set by `/hide`, or after `hide_after` idle.
    pub hidden: bool,
    pin: Option<PinKey>,
    hide_after: Option<Duration>,
    last_key: Instant,
    panic_at: Option<Instant>,
    /// Rows of the message pane when it was last drawn.
    pub page: usize,
}

impl App {
    pub fn new() -> Self {
        let mut app = Self {
            rooms: Vec::new(),
            sel: 0,
            lines: HashMap::new(),
            home: Vec::new(),
            unread: HashMap::new(),
            fresh: 0,
            input: Input::default(),
            secret: None,
            status: Status::default(),
            notice: None,
            scroll: 0,
            quit: false,
            calls: HashMap::new(),
            mic_in: None,
            resyncing: false,
            muted: false,
            ptt: false,
            talking: false,
            talk_until: None,
            release_keys: false,
            echo: false,
            devices: DeviceChoice::default(),
            device_lists: (Vec::new(), Vec::new()),
            mic_level: 0.0,
            speaking: Vec::new(),
            quality: Vec::new(),
            volumes: HashMap::new(),
            cues: Vec::new(),
            effects: Vec::new(),
            notify_on: Notify::Mentions,
            focused: true,
            show_ids: false,
            find: None,
            mouse: false,
            show_files: false,
            files: HashMap::new(),
            speeds: HashMap::new(),
            invites: HashMap::new(),
            qr: None,
            hidden: false,
            pin: None,
            hide_after: None,
            last_key: Instant::now(),
            panic_at: None,
            page: 10,
        };
        app.log(
            "commx · end-to-end encrypted, memory-only chat. Nothing here touches disk.",
            false,
        );
        app.log("/help lists the commands.", false);
        app
    }

    /// The first steps, and whether they're done; empty once they all are.
    pub fn guide(&self) -> Vec<(bool, &'static str)> {
        let steps = vec![
            (
                self.status.alias.is_some(),
                "/alias new <name> --ephemeral   pick a name (forgotten when you quit), or /unlock",
            ),
            (!self.rooms.is_empty(), "/room new <name>                make a room, or /join <code>"),
            (
                self.rooms.iter().any(|r| r.members.len() > 1 || !r.is_host),
                "/invite, then /copy or /qr      send the code to a friend over a channel you trust",
            ),
        ];
        if steps.iter().all(|(done, _)| *done) {
            return Vec::new();
        }
        steps
    }

    /// Any key press, for the idle timer.
    pub fn touched(&mut self, now: Instant) {
        self.last_key = now;
    }

    pub fn tick(&mut self, now: Instant) {
        self.ptt_tick(now);
        let idle = now.saturating_duration_since(self.last_key);
        if self.pin.is_some() && self.hide_after.is_some_and(|t| idle >= t) {
            self.hide();
        }
    }

    fn hide(&mut self) {
        if !self.hidden {
            self.stop_talking();
            self.hidden = true;
            self.qr = None;
            self.input.clear();
            self.secret = None;
        }
    }

    /// Panic key. The first press asks, the second destroys everything.
    pub fn panic_key(&mut self, now: Instant) -> Vec<IpcRequest> {
        if self.panic_at.take().is_some_and(|t| now.duration_since(t) < PANIC_WINDOW) {
            return vec![IpcRequest::Nuke { room_id: None }];
        }
        self.panic_at = Some(now);
        self.notice = Some(Notice { text: "Ctrl-X again destroys every room".into(), error: true });
        Vec::new()
    }

    /// Pasted text is a draft, never keystrokes: a line break in it doesn't
    /// press Enter.
    pub fn paste(&mut self, text: &str) {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        if self.secret.is_some() || self.hidden {
            self.input.insert(text.trim_end_matches('\n').lines().next().unwrap_or(""));
        } else if self.input.text().len() + text.len() > MAX_TEXT_LEN {
            self.notify(format!("too long to paste (max {MAX_TEXT_LEN} bytes)"), true);
        } else {
            let text: String =
                text.chars().filter(|c| *c == '\n' || !c.is_control() || *c == '\t').collect();
            self.input.insert(text.trim_end_matches('\n'));
        }
    }

    /// Tab: complete what's being typed, or go to the next room.
    pub fn tab(&mut self) {
        if self.secret.is_some() || self.hidden {
            return;
        }
        let typed = self.input.text()[..self.input.cursor()].to_string();
        let members = |s: &Self| s.current().map(|r| r.members.clone()).unwrap_or_default();
        let word_at = typed.rfind(char::is_whitespace).map_or(0, |i| i + 1);
        let (cmd, _) = typed.split_once(' ').unwrap_or((&typed, ""));
        let (from, mut options) = if typed.starts_with('/') && !typed.contains(' ') {
            (0, commands::NAMES.iter().map(|s| s.to_string()).collect())
        } else {
            match cmd {
                "/send" => (6, complete_path(&typed[6..])),
                "/go" => (4, self.rooms.iter().map(|r| r.name.clone()).collect()),
                "/kick" | "/ban" | "/verify" | "/volume" => (word_at, members(self)),
                "/alias" => (
                    word_at,
                    ["delete", "list", "new", "passphrase", "use"].map(String::from).to_vec(),
                ),
                "/room" => (word_at, ["lock", "new", "open"].map(String::from).to_vec()),
                _ if typed[word_at..].starts_with('@') => {
                    (word_at, members(self).iter().map(|m| format!("@{m}")).collect())
                }
                _ if self.input.is_empty() => return self.cycle(true),
                _ => return,
            }
        };
        let word = typed[from..].to_lowercase();
        options.retain(|o| o.to_lowercase().starts_with(&word));
        let left = self.input.complete(from, options);
        if !left.is_empty() {
            let mut text = left.iter().take(12).cloned().collect::<Vec<_>>().join("  ");
            if left.len() > 12 {
                text.push('…');
            }
            self.notice = Some(Notice { text, error: false });
        }
    }

    /// Bytes per second a file moved at lately.
    pub fn speed(&self, room_id: &str, no: u32) -> u64 {
        self.speeds.get(&(room_id.to_string(), no)).map_or(0, |s| s.per_sec)
    }

    fn go(&mut self, want: &str) {
        let best = self
            .rooms
            .iter()
            .enumerate()
            .filter_map(|(i, r)| Some((fuzzy(&r.name, want)?, std::cmp::Reverse(i))))
            .max();
        match best {
            Some((_, i)) => self.select(i.0 + 1),
            None if "home".starts_with(&want.to_lowercase()) => self.select(0),
            None => self.notify(format!("no room like '{want}'"), true),
        }
    }

    /// The line meant by `#N`, or the newest that's `mine` (or isn't).
    fn target(&mut self, id: u64, mine: bool) -> Option<u64> {
        if id > 0 {
            return Some(id);
        }
        let room = self.current()?.room_id.clone();
        let recent: Vec<ChatLine> = self.lines.get(&room).map(|l| l.tail(200, 0))?;
        let hit = recent.iter().rev().find(|l| l.id > 0 && !l.system && l.mine == mine);
        if hit.is_none() {
            let whose = if mine { "of yours" } else { "from someone else" };
            self.notify(format!("no message {whose} here"), true);
        }
        hit.map(|l| l.id)
    }

    /// Talk-key event. Holding a key makes terminals auto-repeat it (~30/s),
    /// and some send a release+press pair per repeat, so individual events
    /// must never flip the mic directly — that's what made it flicker.
    /// Instead each event moves a deadline:
    /// - press/repeat: open until the key is released (or, if the terminal
    ///   can't report releases, until auto-repeat stops for `NO_RELEASE_HOLD`);
    /// - release: close after `RELEASE_GRACE`, absorbing release/press pairs.
    pub fn ptt_key(&mut self, pressed: bool, now: Instant) {
        self.talk_until = Some(if !pressed {
            now + RELEASE_GRACE
        } else if self.release_keys {
            now + LONGEST_HOLD
        } else {
            now + NO_RELEASE_HOLD
        });
        self.ptt_tick(now);
    }

    pub fn stop_talking(&mut self) {
        self.talking = false;
        self.talk_until = None;
    }

    /// Re-evaluate the talk deadline (called on every audio tick).
    pub fn ptt_tick(&mut self, now: Instant) {
        self.talking = self.ptt && self.talk_until.is_some_and(|t| t > now);
    }

    /// Is our microphone actually sending sound (vs. silence frames)?
    pub fn mic_open(&self) -> bool {
        !self.muted && (!self.ptt || self.talking)
    }

    fn list_devices(&mut self) {
        self.device_lists = crate::voice::list_devices();
        let (mics, speakers) = self.device_lists.clone();
        let (cur_mic, cur_speaker) = (self.devices.mic.clone(), self.devices.speaker.clone());
        for (title, list, chosen) in
            [("microphones", mics, cur_mic), ("speakers", speakers, cur_speaker)]
        {
            self.log(
                format!(
                    "{title}{}:",
                    if chosen.is_none() { " (using system default)" } else { "" }
                ),
                false,
            );
            if list.is_empty() {
                self.log("  none found", true);
            }
            for (i, name) in list.iter().enumerate() {
                let mark = if chosen.as_deref() == Some(name.as_str()) { "▸" } else { " " };
                self.log(format!("{mark} {}. {name}", i + 1), false);
            }
        }
    }

    /// `2`, an exact name, a unique case-insensitive substring, or `default`.
    fn resolve_device(&mut self, arg: &str, mic: bool) -> Result<Option<String>, String> {
        if arg.eq_ignore_ascii_case("default") {
            return Ok(None);
        }
        if self.device_lists.0.is_empty() && self.device_lists.1.is_empty() {
            self.device_lists = crate::voice::list_devices();
        }
        let list = if mic { &self.device_lists.0 } else { &self.device_lists.1 };
        if let Ok(n) = arg.parse::<usize>() {
            return list
                .get(n.wrapping_sub(1))
                .cloned()
                .map(Some)
                .ok_or_else(|| format!("no device #{n} (see /devices)"));
        }
        if let Some(exact) = list.iter().find(|d| *d == arg) {
            return Ok(Some(exact.clone()));
        }
        let lower = arg.to_lowercase();
        let hits: Vec<&String> =
            list.iter().filter(|d| d.to_lowercase().contains(&lower)).collect();
        match hits.as_slice() {
            [one] => Ok(Some((*one).clone())),
            [] => Err(format!("no device matching '{arg}' (see /devices)")),
            _ => Err(format!("'{arg}' matches several devices; use its number from /devices")),
        }
    }

    /// The room whose call we're in, from any window.
    fn joined_room(&self) -> Option<String> {
        let here = self.mic_in.iter().find(|r| self.calls.get(*r).is_some_and(|c| c.joined));
        here.or_else(|| self.calls.iter().find(|(_, c)| c.joined).map(|(id, _)| id)).cloned()
    }

    /// The room whose call this window is the microphone and speakers of.
    pub fn call_room(&self) -> Option<String> {
        self.joined_room().filter(|r| !self.resyncing && self.mic_in.as_ref() == Some(r))
    }

    fn set_call(&mut self, room_id: &str, call: Option<CallInfo>) {
        let before = match &call {
            Some(c) => self.calls.insert(room_id.to_string(), c.clone()),
            None => self.calls.remove(room_id),
        };
        let here = self.mic_in.as_deref() == Some(room_id);
        let was_in = before.as_ref().is_some_and(|b| b.joined);
        match (call, before) {
            (Some(c), Some(b)) if c.joined && was_in && here => {
                let new = c.participants.iter().any(|p| !b.participants.contains(p));
                let left = b.participants.iter().any(|p| !c.participants.contains(p));
                if new || left {
                    self.cues.push(if new { Cue::Join } else { Cue::Leave });
                }
            }
            (Some(c), _) if c.joined => {}
            // Out of it. Coming back takes another /call.
            _ if here && was_in => self.mic_in = None,
            _ => {}
        }
    }

    pub fn current(&self) -> Option<&RoomSummary> {
        self.sel.checked_sub(1).and_then(|i| self.rooms.get(i))
    }

    pub fn log(&mut self, text: impl Into<String>, error: bool) {
        self.home.push((text.into(), error));
        if self.home.len() > 300 {
            self.home.remove(0);
        }
    }

    pub fn notify(&mut self, text: impl Into<String>, error: bool) {
        let text = text.into();
        self.log(text.clone(), error);
        self.notice = Some(Notice { text, error });
    }

    fn local_line(&mut self, room_id: &str, text: String) {
        let mut line = ChatLine::new(LOCAL, text);
        line.system = true;
        self.log_for(room_id).push_as(0, true, &line);
    }

    /// Count a line that arrived where we aren't looking, and speak up if it
    /// matters.
    fn arrived(&mut self, room_id: &str, line: &ChatLine) {
        let here = self.current().is_some_and(|r| r.room_id == room_id);
        if here && self.fresh > 0 {
            self.fresh += 1;
        }
        if line.mine || line.system {
            if line.mine && here {
                self.fresh = 0;
            }
            return;
        }
        let Some(room) = self.rooms.iter().find(|r| r.room_id == room_id) else { return };
        let mention = room.is_dm || mentions(&line.text, &room.alias);
        if !here {
            let u = self.unread.entry(room_id.to_string()).or_default();
            u.count += 1;
            u.mention |= mention;
        }
        let wanted = match self.notify_on {
            Notify::Off => false,
            Notify::Mentions => mention,
            Notify::All => true,
        };
        if wanted && !(here && self.focused && !self.hidden) {
            self.effects.push(Effect::Alert);
        }
    }

    fn forget(&mut self, room_id: &str) {
        let cur = self.current().map(|r| r.room_id.clone());
        self.rooms.retain(|r| r.room_id != room_id);
        self.lines.remove(room_id);
        self.unread.remove(room_id);
        self.calls.remove(room_id);
        self.mic_in.take_if(|r| r == room_id);
        self.files.remove(room_id);
        self.speeds.retain(|(r, _), _| r != room_id);
        self.invites.remove(room_id);
        self.input.forget(room_id);
        if cur.as_deref() == Some(room_id) {
            // A half-typed message was meant for that room only.
            if self.secret.is_none() {
                self.input.clear();
            }
            self.select(0);
        } else if let Some(cur) = cur {
            let idx = self.rooms.iter().position(|r| r.room_id == cur).map_or(0, |i| i + 1);
            self.sel = idx;
        }
    }

    fn log_for(&mut self, room_id: &str) -> &mut SealedLog {
        self.lines.entry(room_id.to_string()).or_insert_with(|| SealedLog::new(HISTORY))
    }

    pub fn select(&mut self, idx: usize) {
        self.sel = idx.min(self.rooms.len());
        self.scroll = 0;
        self.find = None;
        self.qr = None;
        self.fresh = 0;
        if let Some(r) = self.current() {
            let id = r.room_id.clone();
            self.fresh = self.unread.remove(&id).map_or(0, |u| u.count);
        }
        self.place_input();
    }

    /// Bring up what was being typed in the open room, if anything. Not while
    /// a passphrase or PIN is being typed: that belongs to no room.
    pub fn place_input(&mut self) {
        if self.secret.is_none() && !self.hidden {
            let room = self.current().map(|r| r.room_id.clone()).unwrap_or_default();
            self.input.switch(&room);
        }
    }

    pub fn cycle(&mut self, forward: bool) {
        let n = self.rooms.len() + 1;
        let next = if forward { (self.sel + 1) % n } else { (self.sel + n - 1) % n };
        self.select(next);
    }

    fn upsert_room(&mut self, room: RoomSummary) -> bool {
        self.set_call(&room.room_id, room.call.clone());
        match self.rooms.iter_mut().find(|r| r.room_id == room.room_id) {
            Some(r) => {
                *r = room;
                false
            }
            None => {
                self.rooms.push(room);
                true
            }
        }
    }

    /// Apply an event from the daemon. Returns follow-up requests.
    pub fn on_event(&mut self, ev: IpcEvent) -> Vec<IpcRequest> {
        let mut out = Vec::new();
        match ev {
            IpcEvent::Ok { msg } => self.notify(msg, false),
            IpcEvent::Error { msg } => {
                // Perhaps about the call we asked for.
                if self.call_room().is_none() && !self.resyncing {
                    self.mic_in = None;
                }
                self.notify(msg, true)
            }
            IpcEvent::Status { alias, fingerprint, listen, power, rooms } => {
                self.status = Status { alias, fingerprint, listen, power };
                self.resyncing = false;
                let listed = |id: &String| rooms.iter().any(|r| r.room_id == *id);
                let all = self.rooms.iter().map(|r| r.room_id.clone());
                for id in all.filter(|id| !listed(id)).collect::<Vec<_>>() {
                    self.forget(&id);
                }
                for r in rooms {
                    let id = r.room_id.clone();
                    if self.upsert_room(r) {
                        out.push(IpcRequest::History { room_id: id });
                    }
                }
            }
            IpcEvent::Aliases { list } => {
                if list.is_empty() {
                    self.log("no aliases loaded", false);
                }
                for a in list {
                    self.log(
                        format!(
                            "{} {}  [{}]{}",
                            if a.active { "▸" } else { " " },
                            a.name,
                            a.fingerprint,
                            if a.ephemeral { "  ephemeral" } else { "" }
                        ),
                        false,
                    );
                }
            }
            IpcEvent::InviteCode {
                room_id,
                name,
                code,
                web_link,
                web_cert,
                reusable,
                uses,
                ttl_secs,
            } => {
                let kind = match (reusable, uses.unwrap_or(1)) {
                    (true, _) => "reusable until the room ends or /invite revoke; needs the password — send the password separately".into(),
                    (_, uses) => {
                        let who = match uses {
                            1 => "single use".into(),
                            n => format!("for {n} people"),
                        };
                        format!("{who}, expires in {}", human_secs(ttl_secs.unwrap_or(600)))
                    }
                };
                // Only in the room, so that it goes when the room does.
                self.local_line(
                    &room_id,
                    format!("invite ({kind}) — send it over a channel you trust:"),
                );
                self.local_line(&room_id, code.clone());
                self.invites.insert(room_id.clone(), code);
                if let Some(link) = web_link {
                    self.local_line(&room_id, format!("or open in a browser: {link}"));
                    if let Some(fp) = web_cert {
                        let note =
                            format!("the browser will warn about a self-signed certificate: check its SHA-256 is {fp}");
                        self.local_line(&room_id, note);
                    }
                }
                self.notice = Some(Notice {
                    text: format!("invite ready for #{name}: /copy or /qr"),
                    error: false,
                });
            }
            IpcEvent::Room { room } => {
                let id = room.room_id.clone();
                let name = room.name.clone();
                if self.upsert_room(room) {
                    // Jump to rooms we just created or joined, but not from
                    // under someone's fingers.
                    if self.input.is_empty() && self.secret.is_none() {
                        self.select(self.rooms.len());
                    } else {
                        let text = format!("you're in #{name}: /go {name} or Alt-Down");
                        self.notice = Some(Notice { text, error: false });
                    }
                    out.push(IpcRequest::History { room_id: id });
                }
            }
            IpcEvent::Line { room_id, line } => {
                let log = self.log_for(&room_id);
                // History we just loaded may already have it.
                if line.id == 0 || !log.replace(line.id, &line) {
                    log.push_as(line.id, line.system, &line);
                    self.arrived(&room_id, &line);
                }
            }
            IpcEvent::LineChanged { room_id, line } => {
                let log = self.log_for(&room_id);
                let old = log.get::<ChatLine>(line.id).filter(|o| o.mine && o.text != line.text);
                log.replace(line.id, &line);
                if let Some(old) = old {
                    self.input.forget_message(&room_id, &old.text);
                }
            }
            IpcEvent::LineGone { room_id, id } => {
                let log = self.log_for(&room_id);
                let old = log.get::<ChatLine>(id).filter(|o| o.mine);
                log.remove(id);
                if let Some(old) = old {
                    self.input.forget_message(&room_id, &old.text);
                }
            }
            IpcEvent::History { room_id, lines, offset } => {
                if !self.rooms.iter().any(|r| r.room_id == room_id) {
                    return out;
                }
                // Keep lines we added locally (invites) after whatever
                // history says, and earlier pages before it.
                let old: Vec<ChatLine> =
                    self.lines.remove(&room_id).map(|l| l.all()).unwrap_or_default();
                let (local, earlier): (Vec<_>, Vec<_>) =
                    old.into_iter().partition(|l| l.from == LOCAL);
                let earlier = if offset == 0 { Vec::new() } else { earlier };
                let log = self.log_for(&room_id);
                for l in earlier.iter().chain(&lines).chain(&local) {
                    log.push_as(l.id, l.system, l);
                }
            }
            IpcEvent::Resync => {
                // The microphone stays closed until we know about the call.
                self.resyncing = true;
                self.input.forget_history();
                out.push(IpcRequest::Status);
                for r in &self.rooms {
                    out.push(IpcRequest::History { room_id: r.room_id.clone() });
                }
            }
            IpcEvent::Who { room_id, list } => {
                for w in list {
                    let mut t = format!("{} [{}]", w.name, w.fingerprint);
                    for (on, tag) in [(w.host, "host"), (w.me, "you"), (w.verified, "✓ verified")]
                    {
                        if on {
                            t.push_str(&format!(" · {tag}"));
                        }
                    }
                    if !w.state.is_empty() {
                        t.push_str(&format!(" · {}", w.state));
                    }
                    if let Some(s) = w.last_heard_secs {
                        t.push_str(&format!(" · heard {s}s ago"));
                    }
                    if let Some(id) = w.seen {
                        t.push_str(&format!(" · had seen up to #{id}"));
                    }
                    self.local_line(&room_id, t);
                }
            }
            IpcEvent::Verify { room_id, name, number, verified } => {
                self.local_line(&room_id, format!("safety number with {name}: {number}"));
                self.local_line(
                    &room_id,
                    if verified {
                        format!("✓ you marked {name} as verified in this room")
                    } else {
                        format!(
                            "compare it with {name} in person or on a call; if it matches: /verify {name} ok"
                        )
                    },
                );
            }
            IpcEvent::JoinRequest { name, fingerprint, .. } => {
                self.notice = Some(Notice {
                    text: format!(
                        "{name} [{fingerprint}] wants in: /approve {name} or /deny {name}"
                    ),
                    error: false,
                });
                if self.notify_on != Notify::Off {
                    self.effects.push(Effect::Alert);
                }
            }
            IpcEvent::Doctor { checks } => {
                for (ok, text) in checks {
                    self.log(format!("{} {text}", if ok { "✓" } else { "✗" }), !ok);
                }
                self.select(0);
            }
            IpcEvent::Call { room_id, call } => self.set_call(&room_id, call),
            IpcEvent::SendAnyway { room_id, path, name } => {
                let why = photo::refusal(&name);
                // Too long for the bottom line.
                let text = format!("⚠ {why}. To send it anyway: /send --as-is {path}");
                self.local_line(&room_id, text);
                self.notice = Some(Notice { text: format!("'{name}' wasn't sent"), error: true });
            }
            // Audio goes straight to the engine in main; never stored.
            IpcEvent::VoiceIn { .. } => {}
            IpcEvent::Files { room_id, list } => {
                let now = Instant::now();
                for f in &list {
                    let pct = percent(&f.state);
                    let key = (room_id.clone(), f.no);
                    let s = self.speeds.entry(key).or_insert(Speed { at: now, pct, per_sec: 0 });
                    let ms = now.duration_since(s.at).as_millis() as u64;
                    if ms >= 1000 {
                        let bytes = pct.saturating_sub(s.pct) * (f.size / 100);
                        *s = Speed { at: now, pct, per_sec: bytes / (ms / 1000).max(1) };
                    }
                }
                self.files.insert(room_id, list);
            }
            IpcEvent::Nuked { room_id, name, reason } => {
                self.forget(&room_id);
                self.notify(format!("☢ #{name} nuked — {reason}"), true);
            }
        }
        out
    }

    /// Enter pressed. Returns requests to send.
    pub fn submit(&mut self) -> Vec<IpcRequest> {
        let out = self.entered();
        self.place_input();
        out
    }

    fn entered(&mut self) -> Vec<IpcRequest> {
        if self.hidden {
            let typed = self.input.take();
            let given = pin_key(&typed);
            if self.pin.as_ref().zip(given.as_ref()).is_some_and(|(a, b)| a[..] == b[..]) {
                self.hidden = false;
                self.notice = None;
            } else {
                self.notice = Some(Notice { text: "wrong PIN".into(), error: true });
            }
            return Vec::new();
        }
        let input = self.input.take();
        if let Some(secret) = self.secret.take() {
            return match secret {
                Secret::Unlock => vec![IpcRequest::Unlock { passphrase: input }],
                Secret::NewAlias(name) => {
                    vec![IpcRequest::AliasNew { name, ephemeral: false, passphrase: Some(input) }]
                }
                Secret::InvitePassword(room_id) => {
                    vec![IpcRequest::InvitePassword { room_id, password: input }]
                }
                Secret::JoinPassword(code) => {
                    self.notice = Some(Notice { text: "connecting…".into(), error: false });
                    vec![IpcRequest::Join { code, password: Some(input) }]
                }
                Secret::AliasDelete(name) => vec![IpcRequest::AliasDelete {
                    name,
                    passphrase: (!input.is_empty()).then_some(input),
                }],
                Secret::AliasOld(name) => {
                    self.secret = Some(Secret::AliasNew { name, old: input });
                    Vec::new()
                }
                Secret::AliasNew { name, old } => {
                    vec![IpcRequest::AliasPassphrase { name, old, new: input }]
                }
                Secret::NewPin => {
                    match pin_key(&input).filter(|_| input.chars().count() >= MIN_PIN) {
                        Some(k) => {
                            self.pin = Some(k);
                            if self.hide_after.is_none() {
                                self.hide();
                            }
                        }
                        None => {
                            self.hide_after = None;
                            self.notify(format!("a PIN has at least {MIN_PIN} characters"), true);
                        }
                    }
                    Vec::new()
                }
            };
        }
        if input.trim().is_empty() {
            return Vec::new();
        }
        let cmd = match commands::parse(&input) {
            Ok(c) => c,
            Err(e) => {
                self.notify(e, true);
                return Vec::new();
            }
        };
        let here = self.current().map(|r| r.room_id.clone()).unwrap_or_default();
        if !matches!(cmd, Command::Join(_)) {
            self.input.remember(&here, &input);
        }
        let cmd_kind = if matches!(cmd, Command::Mic(_)) { CmdKind::Mic } else { CmdKind::Other };
        let room = self.current().map(|r| r.room_id.clone());
        let need_room = |s: &mut Self| {
            s.notify("select a room first (Tab)", true);
            Vec::new()
        };
        match cmd {
            Command::Help => {
                for h in commands::HELP {
                    self.log(*h, false);
                }
                self.select(0);
                Vec::new()
            }
            Command::Quit => {
                self.quit = true;
                Vec::new()
            }
            Command::Status => vec![IpcRequest::Status, IpcRequest::AliasList],
            Command::AliasList => {
                self.select(0);
                vec![IpcRequest::AliasList]
            }
            Command::AliasUse(name) => vec![IpcRequest::AliasUse { name }],
            Command::AliasNew { name, ephemeral: true } => {
                vec![IpcRequest::AliasNew { name, ephemeral: true, passphrase: None }]
            }
            Command::AliasNew { name, ephemeral: false } => {
                self.secret = Some(Secret::NewAlias(name));
                Vec::new()
            }
            Command::Unlock => {
                self.secret = Some(Secret::Unlock);
                Vec::new()
            }
            Command::AliasDelete(name) => {
                self.secret = Some(Secret::AliasDelete(name));
                Vec::new()
            }
            Command::AliasPassphrase(name) => {
                self.secret = Some(Secret::AliasOld(name));
                Vec::new()
            }
            Command::RoomNew { name, kill_mode, grace_secs, opts } => {
                vec![IpcRequest::RoomNew { name, kill_mode, grace_secs, dm: false, opts }]
            }
            Command::Dm(name) => vec![IpcRequest::RoomNew {
                name,
                kill_mode: commx_core::room::KillMode::AnyMember,
                grace_secs: commx_core::room::DEFAULT_GRACE_SECS,
                dm: true,
                opts: RoomOpts::default(),
            }],
            Command::Join(code) if code.trim().starts_with("cx2:") => {
                self.secret = Some(Secret::JoinPassword(code));
                Vec::new()
            }
            Command::Join(code) => {
                self.notice = Some(Notice { text: "connecting…".into(), error: false });
                vec![IpcRequest::Join { code, password: None }]
            }
            Command::Invite { ttl_secs, uses } => match room {
                Some(room_id) => vec![IpcRequest::Invite { room_id, ttl_secs, uses }],
                None => need_room(self),
            },
            Command::Qr => {
                match room.and_then(|r| self.invites.get(&r)).cloned() {
                    Some(code) => self.qr = Some(code),
                    None => self.notify("no invite here yet: /invite first", true),
                }
                Vec::new()
            }
            Command::Kick { name, ban } => match room {
                Some(room_id) => vec![IpcRequest::Kick { room_id, name, ban }],
                None => need_room(self),
            },
            Command::RoomLock(locked) => match room {
                Some(room_id) => vec![IpcRequest::Lock { room_id, locked }],
                None => need_room(self),
            },
            Command::Approve { name, allow } => match room {
                Some(room_id) => vec![IpcRequest::Approve { room_id, name, allow }],
                None => need_room(self),
            },
            Command::Who => match room {
                Some(room_id) => vec![IpcRequest::Who { room_id }],
                None => need_room(self),
            },
            Command::Verify { name, confirm } => match room {
                Some(room_id) => vec![IpcRequest::Verify { room_id, name, confirm }],
                None => need_room(self),
            },
            Command::Doctor => {
                self.notify("checking… (can take a few seconds)", false);
                vec![IpcRequest::Doctor]
            }
            Command::InvitePassword => match room {
                Some(room_id) => {
                    self.secret = Some(Secret::InvitePassword(room_id));
                    Vec::new()
                }
                None => need_room(self),
            },
            Command::InviteRevoke => match room {
                Some(room_id) => vec![IpcRequest::InviteRevoke { room_id }],
                None => need_room(self),
            },
            Command::SendFile { path, as_is } => match room {
                Some(room_id) => {
                    vec![IpcRequest::SendFile { room_id, path: expand_path(&path), as_is }]
                }
                None => need_room(self),
            },
            Command::Files => match room {
                Some(room_id) => {
                    self.show_files = !self.show_files;
                    vec![IpcRequest::Files { room_id }]
                }
                None => need_room(self),
            },
            Command::Cancel(no) => match room {
                Some(room_id) => vec![IpcRequest::CancelFile { room_id, no }],
                None => need_room(self),
            },
            Command::Reply { id, text } => match (room, self.target(id, false)) {
                (Some(room_id), Some(id)) => {
                    self.scroll = 0;
                    vec![IpcRequest::Send { room_id, text, reply_to: Some(id), ttl_secs: None }]
                }
                _ => Vec::new(),
            },
            Command::React { id, emoji } => match (room, self.target(id, false)) {
                (Some(room_id), Some(id)) => vec![IpcRequest::React { room_id, id, emoji }],
                _ => Vec::new(),
            },
            Command::Edit { id, text } => match (room, self.target(id, true)) {
                (Some(room_id), Some(id)) => vec![IpcRequest::Edit { room_id, id, text }],
                _ => Vec::new(),
            },
            Command::Delete { id } => match (room, self.target(id, true)) {
                (Some(room_id), Some(id)) => vec![IpcRequest::Delete { room_id, id }],
                _ => Vec::new(),
            },
            Command::Timed { ttl_secs, text } => match room {
                Some(room_id) => {
                    let ttl_secs = Some(ttl_secs);
                    vec![IpcRequest::Send { room_id, text, reply_to: None, ttl_secs }]
                }
                None => need_room(self),
            },
            Command::Ids => {
                self.show_ids = !self.show_ids;
                Vec::new()
            }
            Command::Find(text) => {
                self.scroll = 0;
                self.find = (!text.is_empty()).then_some(text);
                Vec::new()
            }
            Command::Copy(None) => {
                match room.and_then(|r| self.invites.get(&r)).cloned() {
                    Some(text) => {
                        self.effects.push(Effect::Copy { text, clear_later: true });
                        self.notify(
                            "invite sent to the clipboard (if your terminal allows it); wiped in 60s",
                            false,
                        );
                    }
                    None => self.notify("no invite here: /invite first, or /copy #N", true),
                }
                Vec::new()
            }
            Command::Copy(Some(id)) => {
                let line =
                    room.and_then(|r| self.lines.get(&r)).and_then(|l| l.get::<ChatLine>(id));
                match line {
                    Some(l) => {
                        let text = l.text.clone();
                        self.effects.push(Effect::Copy { text, clear_later: false });
                        self.notify("sent to the clipboard, where other apps can read it", false);
                    }
                    None => self.notify(format!("no message #{id} here (see /ids)"), true),
                }
                Vec::new()
            }
            Command::Go(want) => {
                self.go(&want);
                Vec::new()
            }
            Command::Hide => {
                if self.pin.is_some() {
                    self.hide();
                } else {
                    self.secret = Some(Secret::NewPin);
                }
                Vec::new()
            }
            Command::HideAfter(secs) => {
                self.hide_after = (secs > 0).then(|| Duration::from_secs(secs));
                if secs > 0 && self.pin.is_none() {
                    self.secret = Some(Secret::NewPin);
                }
                Vec::new()
            }
            Command::Mouse => {
                self.mouse = !self.mouse;
                self.effects.push(Effect::Mouse(self.mouse));
                self.notify(
                    if self.mouse {
                        "mouse on: click rooms, wheel scrolls (hold Shift to select text)"
                    } else {
                        "mouse off"
                    },
                    false,
                );
                Vec::new()
            }
            Command::Notify(how) => {
                self.notify_on = match how.as_str() {
                    "off" => Notify::Off,
                    "all" => Notify::All,
                    _ => Notify::Mentions,
                };
                self.notify(format!("notifications: {how}"), false);
                Vec::new()
            }
            Command::Volume { name, percent } => {
                self.notify(format!("{name} → {percent}%"), false);
                self.volumes.insert(name, percent as f32 / 100.0);
                Vec::new()
            }
            Command::Radio => match room {
                Some(room_id) => vec![IpcRequest::Radio { room_id }],
                None => need_room(self),
            },
            Command::Save { no, dest } => match room {
                Some(room_id) => {
                    let dest = dest.map(|d| expand_path(&d)).unwrap_or_else(default_download_dir);
                    vec![IpcRequest::SaveFile { room_id, no, dest }]
                }
                None => need_room(self),
            },
            Command::Call => match room {
                Some(room_id) => {
                    let joined = self.joined_room();
                    if joined.as_ref().is_some_and(|r| *r != room_id) {
                        self.notify("hang up your other call first", true);
                        return Vec::new();
                    }
                    let take_over = joined.is_some() && self.call_room().is_none();
                    self.mic_in = Some(room_id.clone());
                    if take_over {
                        self.notify("talking from this window now", false);
                        return Vec::new();
                    }
                    vec![IpcRequest::Call { room_id }]
                }
                None => need_room(self),
            },
            Command::Hangup => match self.joined_room() {
                Some(room_id) => {
                    self.mic_in = None;
                    vec![IpcRequest::Hangup { room_id }]
                }
                None => {
                    self.notify("you're not in a call", true);
                    Vec::new()
                }
            },
            Command::Mute => {
                self.muted = !self.muted;
                self.cues.push(if self.muted { Cue::Mute } else { Cue::Unmute });
                self.notify(
                    if self.muted {
                        "microphone muted (still sending silence)"
                    } else {
                        "microphone on"
                    },
                    false,
                );
                Vec::new()
            }
            Command::Ptt => {
                self.ptt = !self.ptt;
                self.stop_talking();
                self.notify(
                    if self.ptt {
                        "push-to-talk on: hold Space with an empty input"
                    } else {
                        "push-to-talk off: open mic"
                    },
                    false,
                );
                Vec::new()
            }
            Command::EchoTest => {
                if !self.echo && self.call_room().is_some() {
                    self.notify("hang up first; the echo test uses your mic and speakers", true);
                    return Vec::new();
                }
                self.echo = !self.echo;
                self.notify(
                    if self.echo {
                        "echo test: speak, you'll hear yourself ~1s later (headphones!) — /echotest to stop"
                    } else {
                        "echo test stopped"
                    },
                    false,
                );
                Vec::new()
            }
            Command::Devices => {
                self.list_devices();
                self.select(0);
                Vec::new()
            }
            Command::Mic(arg) | Command::Speaker(arg) => {
                let mic = matches!(cmd_kind, CmdKind::Mic);
                match self.resolve_device(&arg, mic) {
                    Ok(choice) => {
                        let label = choice.clone().unwrap_or_else(|| "system default".into());
                        if mic {
                            self.devices.mic = choice;
                        } else {
                            self.devices.speaker = choice;
                        }
                        self.notify(
                            format!("{} → {label}", if mic { "microphone" } else { "speakers" }),
                            false,
                        );
                    }
                    Err(e) => self.notify(e, true),
                }
                Vec::new()
            }
            Command::Nuke { all: true } => vec![IpcRequest::Nuke { room_id: None }],
            Command::Nuke { all: false } => match room {
                Some(room_id) => vec![IpcRequest::Nuke { room_id: Some(room_id) }],
                None => need_room(self),
            },
            Command::Say(text) => match room {
                Some(room_id) => {
                    self.scroll = 0;
                    vec![IpcRequest::Send { room_id, text, reply_to: None, ttl_secs: None }]
                }
                None => need_room(self),
            },
        }
    }
}

/// "receiving 40%" → 40.
fn percent(state: &str) -> u64 {
    let digits = state.trim_end_matches('%').rsplit(' ').next().unwrap_or("");
    if state.ends_with('%') {
        digits.parse().unwrap_or(0)
    } else {
        0
    }
}

/// Is `name` a word of `text`?
fn mentions(text: &str, name: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || "_-+.".contains(c);
    let name = name.to_lowercase();
    text.to_lowercase()
        .split(|c: char| !is_name(c))
        .any(|w| w == name || w.trim_end_matches('.') == name)
}

type PinKey = zeroize::Zeroizing<[u8; 32]>;

fn pin_key(pin: &str) -> Option<PinKey> {
    // Only ever compared with itself in memory; the slowness is what counts.
    commx_core::invite::password_key(pin, &[0; 16], b"commx-screen-pin").ok()
}

/// File names starting with what's typed; folders end in a separator.
fn complete_path(typed: &str) -> Vec<String> {
    let split = typed.rfind(std::path::is_separator).map_or(0, |i| i + 1);
    let (dir, prefix) = typed.split_at(split);
    let real = if dir.is_empty() { ".".to_string() } else { expand_path(dir) };
    let Ok(entries) = std::fs::read_dir(real) else { return Vec::new() };
    let mut out: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let shown =
                name.starts_with(prefix) && (prefix.starts_with('.') || !name.starts_with('.'));
            let sep = if e.path().is_dir() { std::path::MAIN_SEPARATOR_STR } else { "" };
            shown.then(|| format!("{dir}{name}{sep}"))
        })
        .take(500)
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room(id: &str, members: &[&str]) -> RoomSummary {
        serde_json::from_value(serde_json::json!({
            "room_id": id, "name": id, "kill_mode": "HostOnly", "grace_secs": 15, "is_dm": false,
            "is_host": true, "alias": "me", "host_fp": "x", "members": members,
        }))
        .unwrap()
    }

    fn status(rooms: &[&str]) -> IpcEvent {
        IpcEvent::Status {
            alias: Some("me".into()),
            fingerprint: None,
            listen: String::new(),
            power: String::new(),
            rooms: rooms.iter().map(|r| room(r, &["me", "bob"])).collect(),
        }
    }

    fn line(app: &mut App, room: &str, id: u64, text: &str, mine: bool) {
        let mut l = ChatLine::new(if mine { "me" } else { "bob" }, text);
        (l.id, l.mine) = (id, mine);
        app.on_event(IpcEvent::Line { room_id: room.into(), line: l });
    }

    fn enter(app: &mut App, s: &str) -> Vec<IpcRequest> {
        app.input.set(s.into());
        app.submit()
    }

    #[test]
    fn unread_mentions_and_alerts() {
        let mut app = App::new();
        app.on_event(status(&["a", "b"]));
        app.select(1);
        line(&mut app, "b", 1, "hello", false);
        assert!(app.effects.is_empty(), "no mention");
        line(&mut app, "b", 2, "hey Me, look", false);
        assert_eq!(app.effects, vec![Effect::Alert]);
        assert_eq!(app.unread["b"].count, 2);
        assert!(app.unread["b"].mention);
        app.select(2);
        assert_eq!(app.fresh, 2);
        line(&mut app, "b", 3, "me again", false);
        assert_eq!((app.fresh, app.effects.len()), (3, 1), "looking at it: no alert");
        line(&mut app, "b", 4, "hi", true);
        assert_eq!(app.fresh, 0);
        assert!(!mentions("some time", "me") && mentions("@me: x", "me") && mentions("me.", "me"));
    }

    #[test]
    fn a_draft_stays_with_its_room() {
        let mut app = App::new();
        app.on_event(status(&["a", "c"]));
        app.select(1);
        app.input.set("for a".into());
        // A join that took a while finishes while we're typing.
        app.on_event(IpcEvent::Room { room: room("b", &["me", "bob"]) });
        assert_eq!(app.current().unwrap().room_id, "a");
        app.select(3);
        assert!(app.input.is_empty());
        app.input.set("for b".into());
        app.select(1);
        assert_eq!(app.input.text(), "for a");
        // Asked for a passphrase: that's no draft.
        app.input.clear();
        enter(&mut app, "/unlock");
        app.input.set("passphrase".into());
        app.select(2);
        assert_eq!(app.input.text(), "passphrase");
        app.submit();
        assert!(app.input.is_empty());
        app.select(1);
        assert!(app.input.is_empty());
        app.select(3);
        let sent = app.submit();
        assert!(
            matches!(&sent[..], [IpcRequest::Send { room_id, text, .. }] if room_id == "b" && text == "for b")
        );
        // With nothing typed, a new room opens by itself.
        app.on_event(IpcEvent::Room { room: room("d", &["me"]) });
        assert_eq!(app.current().unwrap().room_id, "d");
        // And a room takes its draft along when it ends.
        app.input.set("for d".into());
        app.select(1);
        app.on_event(IpcEvent::Nuked { room_id: "d".into(), name: "d".into(), reason: "x".into() });
        app.on_event(IpcEvent::Room { room: room("d", &["me"]) });
        assert!(app.input.is_empty());
    }

    #[test]
    fn up_doesnt_bring_back_what_expired() {
        let mut app = App::new();
        app.on_event(status(&["a"]));
        app.select(1);
        enter(&mut app, "/ttl 1s temporary");
        line(&mut app, "a", 1, "temporary", true);
        enter(&mut app, "typo");
        line(&mut app, "a", 2, "typo", true);
        let mut l = ChatLine::new("me", "fixed");
        (l.id, l.mine) = (2, true);
        app.on_event(IpcEvent::LineChanged { room_id: "a".into(), line: l });
        app.on_event(IpcEvent::LineGone { room_id: "a".into(), id: 1 });
        app.input.up("a");
        assert!(app.input.is_empty(), "{}", app.input.text());
    }

    fn call(app: &mut App, joined: Option<bool>) {
        let call = joined.map(|joined| CallInfo { participants: vec!["me".into()], joined });
        app.on_event(IpcEvent::Call { room_id: "a".into(), call });
    }

    #[test]
    fn the_microphone_opens_only_where_call_was_typed() {
        let mut app = App::new();
        app.on_event(status(&["a"]));
        app.select(1);
        call(&mut app, Some(true));
        assert!(app.call_room().is_none(), "another window joined");
        assert!(enter(&mut app, "/call").is_empty(), "already in it");
        assert_eq!(app.call_room().as_deref(), Some("a"));
        call(&mut app, Some(false));
        call(&mut app, Some(true));
        assert!(app.call_room().is_none(), "left, and came back elsewhere");
        assert!(matches!(enter(&mut app, "/hangup")[..], [IpcRequest::Hangup { .. }]));
        call(&mut app, None);

        // The usual way; a status in between says nothing new.
        assert!(matches!(enter(&mut app, "/call")[..], [IpcRequest::Call { .. }]));
        app.on_event(status(&["a"]));
        call(&mut app, Some(true));
        assert!(app.call_room().is_some());
        enter(&mut app, "/hangup");
        assert!(app.call_room().is_none(), "at once");
        call(&mut app, None);

        enter(&mut app, "/call");
        app.on_event(IpcEvent::Error { msg: "no".into() });
        call(&mut app, Some(true));
        assert!(app.call_room().is_none(), "ours failed");
    }

    #[test]
    fn a_missed_hangup_closes_the_microphone() {
        for still_in in [false, true] {
            let mut app = App::new();
            app.on_event(status(&["a"]));
            app.select(1);
            enter(&mut app, "/call");
            call(&mut app, Some(true));
            let asked = app.on_event(IpcEvent::Resync);
            assert!(matches!(asked[..], [IpcRequest::Status, IpcRequest::History { .. }]));
            assert!(app.call_room().is_none(), "not before we know");
            let mut answer = status(&["a"]);
            if let (IpcEvent::Status { rooms, .. }, true) = (&mut answer, still_in) {
                rooms[0].call = app.calls.get("a").cloned();
            }
            app.on_event(answer);
            assert_eq!(app.call_room().is_some(), still_in);
            call(&mut app, Some(true));
            assert_eq!(app.call_room().is_some(), still_in);
        }
    }

    #[test]
    fn an_invite_says_what_it_allows_and_goes_with_the_room() {
        let mut app = App::new();
        app.on_event(status(&["a"]));
        let ev = serde_json::json!({
            "ev": "invite_code", "room_id": "a", "name": "a", "code": "cx1:secret",
            "web_link": "http://x/#cx1:secret", "uses": 2, "ttl_secs": 5400,
        });
        app.on_event(serde_json::from_value(ev).unwrap());
        let shown: Vec<String> =
            app.lines["a"].all::<ChatLine>().iter().map(|l| l.text.clone()).collect();
        assert!(shown[0].contains("for 2 people, expires in 1h30m"), "{shown:?}");
        assert!(app.home.iter().all(|(l, _)| !l.contains("cx1:")));
    }

    #[test]
    fn history_of_a_room_that_ended_is_ignored() {
        let mut app = App::new();
        let lines = vec![ChatLine::new("bob", "earlier")];
        app.on_event(IpcEvent::History { room_id: "a".into(), offset: 0, lines });
        assert!(app.lines.is_empty());
    }

    #[test]
    fn a_nuked_room_leaves_nothing_behind() {
        let mut app = App::new();
        app.on_event(status(&["a"]));
        app.select(1);
        line(&mut app, "a", 1, "secret", false);
        enter(&mut app, "typed secret");
        app.input.set("half a secret".into());
        app.on_event(IpcEvent::Nuked { room_id: "a".into(), name: "a".into(), reason: "x".into() });
        assert!(app.lines.is_empty() && app.input.is_empty() && app.rooms.is_empty());
        app.input.up("a");
        assert!(app.input.is_empty(), "input history is gone too");
    }

    #[test]
    fn rooms_the_daemon_forgot_disappear() {
        let mut app = App::new();
        app.on_event(status(&["a", "b"]));
        app.on_event(status(&["b"]));
        assert_eq!(app.rooms.len(), 1);
        assert_eq!(app.on_event(IpcEvent::Resync).len(), 2);
    }

    #[test]
    fn history_pages_join_up_without_repeats() {
        let mut app = App::new();
        app.on_event(status(&["a"]));
        app.local_line("a", "an invite".into());
        let page = |from: u64, offset| IpcEvent::History {
            room_id: "a".into(),
            offset,
            lines: (from..from + 3)
                .map(|id| {
                    let mut l = ChatLine::new("bob", format!("m{id}"));
                    l.id = id;
                    l
                })
                .collect(),
        };
        app.on_event(page(1, 0));
        app.on_event(page(4, 3));
        line(&mut app, "a", 6, "m6", false);
        let texts: Vec<String> =
            app.lines["a"].all::<ChatLine>().iter().map(|l| l.text.clone()).collect();
        assert_eq!(texts, ["m1", "m2", "m3", "m4", "m5", "m6", "an invite"]);
        app.on_event(page(1, 0));
        assert_eq!(app.lines["a"].len(), 4, "a fresh load replaces");
    }

    #[test]
    fn pasting_never_runs_anything() {
        let mut app = App::new();
        app.paste("/nuke all\r\nrm -rf\n");
        assert_eq!(app.input.text(), "/nuke all\nrm -rf");
        assert!(app.submit().is_empty(), "and the whole isn't a command either");
        app.secret = Some(Secret::Unlock);
        app.input.clear();
        app.paste("passphrase\n");
        assert_eq!(app.input.text(), "passphrase");
    }

    #[test]
    fn panic_key_needs_two_quick_presses() {
        let mut app = App::new();
        let t = Instant::now();
        assert!(app.panic_key(t).is_empty());
        assert!(app.panic_key(t + Duration::from_secs(5)).is_empty(), "too slow");
        let r = app.panic_key(t + Duration::from_secs(6));
        assert!(matches!(r[..], [IpcRequest::Nuke { room_id: None }]));
    }

    #[test]
    fn hiding_needs_the_pin_to_come_back() {
        let mut app = App::new();
        enter(&mut app, "/hide after 5m");
        enter(&mut app, "123");
        assert!(app.pin.is_none(), "too short");
        enter(&mut app, "/hide after 5m");
        enter(&mut app, "1234");
        assert!(!app.hidden);
        app.tick(Instant::now() + Duration::from_secs(200));
        assert!(!app.hidden);
        app.tick(Instant::now() + Duration::from_secs(301));
        assert!(app.hidden);
        assert!(enter(&mut app, "/nuke all").is_empty() && app.hidden, "commands don't run");
        enter(&mut app, "1234");
        assert!(!app.hidden);
    }

    #[test]
    fn message_commands_find_their_target() {
        let mut app = App::new();
        app.on_event(status(&["a"]));
        app.select(1);
        assert!(enter(&mut app, "/reply hi").is_empty(), "nothing to answer");
        line(&mut app, "a", 5, "question", false);
        line(&mut app, "a", 6, "typo", true);
        let r = enter(&mut app, "/reply yes");
        assert!(matches!(&r[..], [IpcRequest::Send { reply_to: Some(5), .. }]));
        assert!(matches!(&enter(&mut app, "/edit fix")[..], [IpcRequest::Edit { id: 6, .. }]));
        assert!(matches!(&enter(&mut app, "/delete #5")[..], [IpcRequest::Delete { id: 5, .. }]));
    }

    #[test]
    fn tab_completes_commands_names_and_rooms() {
        let mut app = App::new();
        app.on_event(status(&["a", "lounge"]));
        app.select(1);
        app.input.insert("/ver");
        app.tab();
        app.input.insert("b");
        app.tab();
        assert_eq!(app.input.text(), "/verify bob ");
        app.input.set("hi @b".into());
        app.tab();
        assert_eq!(app.input.text(), "hi @bob ");
        app.input.clear();
        app.tab();
        assert_eq!(app.sel, 2, "empty line: next room");
        enter(&mut app, "/go a");
        assert_eq!(app.sel, 1);
        enter(&mut app, "/go lng");
        assert_eq!(app.sel, 2);
    }

    #[test]
    fn call_changes_make_a_sound_only_when_we_are_in_it() {
        let mut app = App::new();
        app.mic_in = Some("a".into());
        let call = |who: &[&str], joined| IpcEvent::Call {
            room_id: "a".into(),
            call: Some(CallInfo {
                participants: who.iter().map(|s| s.to_string()).collect(),
                joined,
            }),
        };
        app.on_event(call(&["bob"], false));
        app.on_event(call(&["bob", "me"], true));
        assert!(app.cues.is_empty());
        app.on_event(call(&["bob", "me", "eve"], true));
        app.on_event(call(&["me", "eve"], true));
        assert_eq!(app.cues, vec![Cue::Join, Cue::Leave]);
    }

    #[test]
    fn ptt_and_mute_gate_the_mic() {
        let mut app = App::new();
        assert!(app.mic_open());
        app.ptt = true;
        assert!(!app.mic_open(), "ptt idle");
        app.talking = true;
        assert!(app.mic_open(), "ptt held");
        app.muted = true;
        assert!(!app.mic_open(), "mute wins");
    }

    /// Holding the key: initial press, OS repeat delay, then ~30 Hz repeats.
    fn hold(app: &mut App, t0: Instant, release_pairs: bool) -> Vec<bool> {
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut open = Vec::new();
        app.ptt_key(true, ms(0));
        open.push(app.talking);
        for n in (500..1500).step_by(33) {
            if release_pairs {
                app.ptt_key(false, ms(n));
                open.push(app.talking);
            }
            app.ptt_key(true, ms(n + 1));
            open.push(app.talking);
            app.ptt_tick(ms(n + 20));
            open.push(app.talking);
        }
        open
    }

    #[test]
    fn holding_ptt_never_flickers_without_release_events() {
        let mut app = App::new();
        app.ptt = true;
        let t0 = Instant::now();
        app.ptt_tick(t0 + Duration::from_millis(300)); // inside the OS repeat delay
        assert!(!app.talking);
        assert!(hold(&mut app, t0, false).iter().all(|o| *o), "flickered while held");
        app.ptt_tick(t0 + Duration::from_millis(1500 + 800));
        assert!(!app.talking, "closes once repeats stop");
    }

    #[test]
    fn holding_ptt_never_flickers_with_release_repeat_pairs() {
        let mut app = App::new();
        app.ptt = true;
        app.release_keys = true;
        let t0 = Instant::now();
        assert!(hold(&mut app, t0, true).iter().all(|o| *o), "flickered while held");
        app.ptt_key(false, t0 + Duration::from_millis(2000));
        assert!(app.talking, "grace after release");
        app.ptt_tick(t0 + Duration::from_millis(2200));
        assert!(!app.talking, "closed after real release");
    }

    #[test]
    fn resolves_devices_by_number_name_and_substring() {
        let mut app = App::new();
        app.device_lists = (
            vec!["MacBook Pro Microphone".into(), "USB Headset Mic".into()],
            vec!["AirPods".into()],
        );
        assert_eq!(app.resolve_device("2", true).unwrap().as_deref(), Some("USB Headset Mic"));
        assert_eq!(app.resolve_device("usb", true).unwrap().as_deref(), Some("USB Headset Mic"));
        assert_eq!(app.resolve_device("default", true).unwrap(), None);
        assert!(app.resolve_device("mic", true).is_err(), "ambiguous");
        assert!(app.resolve_device("9", true).is_err());
        assert_eq!(app.resolve_device("airpods", false).unwrap().as_deref(), Some("AirPods"));
    }
}
