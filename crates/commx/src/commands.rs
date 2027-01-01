//! Slash-command parsing for the input line.

use commx_core::ipc::RoomOpts;
use commx_core::room::{KillMode, DEFAULT_GRACE_SECS};

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    AliasNew {
        name: String,
        ephemeral: bool,
    },
    AliasUse(String),
    AliasList,
    AliasDelete(String),
    AliasPassphrase(String),
    Unlock,
    RoomNew {
        name: String,
        kill_mode: KillMode,
        grace_secs: u64,
        opts: RoomOpts,
    },
    Dm(String),
    Invite {
        ttl_secs: Option<u64>,
        uses: Option<u32>,
    },
    InvitePassword,
    InviteRevoke,
    Qr,
    Join(String),
    Kick {
        name: String,
        ban: bool,
    },
    RoomLock(bool),
    Approve {
        name: String,
        allow: bool,
    },
    Who,
    Verify {
        name: String,
        confirm: bool,
    },
    Doctor,
    Nuke {
        all: bool,
    },
    SendFile {
        path: String,
        /// Even if it may say where and when it was made.
        as_is: bool,
    },
    Files,
    Cancel(u32),
    Save {
        no: u32,
        dest: Option<String>,
    },
    Call,
    Hangup,
    Radio,
    Mute,
    Ptt,
    EchoTest,
    Devices,
    Mic(String),
    Speaker(String),
    Volume {
        name: String,
        percent: u32,
    },
    Status,
    Quit,
    /// `id` 0: the newest one it makes sense for.
    Reply {
        id: u64,
        text: String,
    },
    React {
        id: u64,
        emoji: String,
    },
    Edit {
        id: u64,
        text: String,
    },
    Delete {
        id: u64,
    },
    Timed {
        ttl_secs: u32,
        text: String,
    },
    Ids,
    Find(String),
    Copy(Option<u64>),
    Go(String),
    Hide,
    HideAfter(u64),
    Mouse,
    Notify(String),
    Say(String),
}

pub const HELP: &[&str] = &[
    "PEOPLE",
    "/alias new <name> [--ephemeral]   new alias (persistent ones ask for a passphrase)",
    "/alias use|delete|passphrase <name> · /alias list",
    "/unlock                           load saved aliases (asks for passphrase)",
    "/who                              who's here, their connection, what they've seen",
    "/verify <name> [ok]               compare safety numbers; 'ok' marks them checked",
    "ROOMS",
    "/room new <name> [options]        host a room; default kill switch: host-only, 15s",
    "    --any-member  --grace 30s     who ends the room by dropping, and how fast",
    "    --reconnect                   let members come back within the grace time",
    "    --approve  --announce         let people in by hand; only you can write",
    "    --ttl 5m  --max-age 2h        messages disappear; the room ends by itself",
    "/dm <label>                       host a 2-person DM (any drop nukes it)",
    "/invite [--uses N] [--ttl 1h]     fresh invite for this room (host only)",
    "/invite pw | revoke               reusable invite that needs a password / end it",
    "/qr  /copy                        show the last invite as a QR code / copy it",
    "/join <cx1:...|cx2:...>           join from an invite code (cx2 asks for its password)",
    "/approve <name>  /deny <name>     answer someone waiting to join",
    "/kick <name>  /ban <name>  /room lock|open",
    "/go <name>                        switch room (or Alt+1..9)",
    "/nuke  /nuke all                  destroy this room / everything (or Ctrl-X twice)",
    "MESSAGES   (N: a message number, see /ids; without it, the latest one)",
    "/reply [#N] <text>  /react [#N] 👍  /edit [#N] <text>  /delete [#N]",
    "/ttl 30s <text>                   a message that disappears",
    "/ids  /find [text]  /copy #N      show numbers / search / copy a message",
    "FILES",
    "/send <path>                      share a file with this room (max 256 MiB)",
    "/send --as-is <path>              the same for a photo or video that commx can't clean",
    "/files  /save <n> [path]  /cancel <n>",
    "CALLS",
    "/call  /hangup  /mute  /ptt       voice; push-to-talk: hold Space (empty input)",
    "/volume <name> <0-200>            how loud someone is for you",
    "/devices  /mic <n>  /speaker <n>  pick audio devices · /echotest hear yourself",
    "THIS APP",
    "/hide  /hide after 5m             cover the screen until you type a PIN",
    "/notify off|mentions|all  /mouse  /doctor  /status  /radio  /help  /quit",
    "Tab completes or switches rooms · PgUp/PgDn scroll · Alt+Enter new line · Ctrl-C quit",
];

/// Every command, for completion.
pub const NAMES: &[&str] = &[
    "/alias",
    "/approve",
    "/ban",
    "/call",
    "/cancel",
    "/copy",
    "/delete",
    "/deny",
    "/devices",
    "/dm",
    "/doctor",
    "/echotest",
    "/edit",
    "/files",
    "/find",
    "/go",
    "/hangup",
    "/help",
    "/hide",
    "/ids",
    "/invite",
    "/join",
    "/kick",
    "/mic",
    "/mouse",
    "/mute",
    "/notify",
    "/nuke",
    "/ptt",
    "/qr",
    "/quit",
    "/radio",
    "/react",
    "/reply",
    "/room",
    "/save",
    "/send",
    "/speaker",
    "/status",
    "/ttl",
    "/unlock",
    "/verify",
    "/volume",
    "/who",
];

const ROOM_USAGE: &str = "/room new <name> [--any-member] [--grace 30s] [--reconnect] [--approve] \
                          [--announce] [--ttl 5m] [--max-age 2h] | lock | open";

/// `90`, `90s`, `5m`, `2h`, `1d` → seconds.
fn duration(s: &str) -> Option<u64> {
    let digits = s.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match &s[digits.len()..] {
        "" | "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    digits.parse::<u64>().ok()?.checked_mul(unit)
}

/// Invite codes, also inside `commx:` and browser links.
pub fn invite_in(s: &str) -> Option<&str> {
    let at = ["cx1:", "cx2:"].iter().filter_map(|p| s.find(p)).min()?;
    Some(s[at..].trim_end())
}

pub fn parse(input: &str) -> Result<Command, String> {
    let input = input.trim();
    if !input.starts_with('/') {
        return Ok(Command::Say(input.to_string()));
    }
    let cmd = input.split_whitespace().next().unwrap_or_default();
    let tail = input[cmd.len()..].trim_start();
    let rest: Vec<&str> = tail.split_whitespace().collect();
    let usage = |u: &str| Err(format!("usage: {u}"));
    // `#12 rest of the text`, or just the text (id 0).
    let target = || match tail.strip_prefix('#') {
        Some(t) => {
            let n = t.split_whitespace().next().unwrap_or_default();
            let id = n.parse::<u64>().map_err(|_| "a number is expected after #".to_string())?;
            Ok::<_, String>((id, t[n.len()..].trim().to_string()))
        }
        None => Ok((0, tail.to_string())),
    };
    match (cmd, rest.as_slice()) {
        ("/help" | "/h", _) => Ok(Command::Help),
        ("/quit" | "/q" | "/exit", _) => Ok(Command::Quit),
        ("/status" | "/fp", _) => Ok(Command::Status),
        ("/unlock", _) => Ok(Command::Unlock),
        ("/aliases", _) | ("/alias", ["list"]) => Ok(Command::AliasList),
        ("/alias", ["use", name]) => Ok(Command::AliasUse(name.to_string())),
        ("/alias", ["delete", name]) => Ok(Command::AliasDelete(name.to_string())),
        ("/alias", ["passphrase", name]) => Ok(Command::AliasPassphrase(name.to_string())),
        ("/alias", ["new", name, flags @ ..]) => {
            let ephemeral = flags.iter().any(|f| *f == "--ephemeral" || *f == "-e");
            Ok(Command::AliasNew { name: name.to_string(), ephemeral })
        }
        ("/alias", _) => {
            usage("/alias new <name> [--ephemeral] | use|delete|passphrase <name> | list")
        }
        ("/room", ["new", args @ ..]) => {
            let mut name = Vec::new();
            let mut kill_mode = KillMode::HostOnly;
            let mut grace_secs = DEFAULT_GRACE_SECS;
            let mut opts = RoomOpts::default();
            let mut it = args.iter();
            while let Some(a) = it.next() {
                let mut time = || {
                    it.next()
                        .and_then(|g| duration(g))
                        .ok_or_else(|| format!("{a} needs a time, like 30s, 5m or 2h"))
                };
                match *a {
                    "--any-member" | "--any" => kill_mode = KillMode::AnyMember,
                    "--host-only" => kill_mode = KillMode::HostOnly,
                    "--grace" => grace_secs = time()?,
                    "--ttl" => {
                        opts.ttl_secs = Some(u32::try_from(time()?).map_err(|_| "--ttl too long")?)
                    }
                    "--max-age" => opts.max_age_secs = Some(time()?),
                    "--reconnect" => opts.resume = true,
                    "--approve" => opts.approve = true,
                    "--announce" => opts.announce_only = true,
                    w if w.starts_with("--") => return Err(format!("unknown option {w}")),
                    w => name.push(w),
                }
            }
            if name.is_empty() {
                return usage(ROOM_USAGE);
            }
            Ok(Command::RoomNew { name: name.join(" "), kill_mode, grace_secs, opts })
        }
        ("/room", ["lock"]) => Ok(Command::RoomLock(true)),
        ("/room", ["open" | "unlock"]) => Ok(Command::RoomLock(false)),
        ("/room", _) => usage(ROOM_USAGE),
        ("/dm", label) if !label.is_empty() => Ok(Command::Dm(label.join(" "))),
        ("/dm", _) => usage("/dm <label>"),
        ("/invite", ["pw" | "password"]) => Ok(Command::InvitePassword),
        ("/invite", ["revoke"]) => Ok(Command::InviteRevoke),
        ("/invite", args) => {
            let (mut ttl_secs, mut uses) = (None, None);
            for pair in args.chunks(2) {
                match pair {
                    ["--ttl", t] => ttl_secs = Some(duration(t).ok_or("--ttl needs a time")?),
                    ["--uses", n] => uses = Some(n.parse().map_err(|_| "--uses needs a number")?),
                    _ => return usage("/invite [--uses N] [--ttl 1h] | pw | revoke"),
                }
            }
            Ok(Command::Invite { ttl_secs, uses })
        }
        ("/qr", _) => Ok(Command::Qr),
        ("/join", [code]) => Ok(Command::Join(invite_in(code).unwrap_or(code).to_string())),
        ("/join", _) => usage("/join <cx1:...|cx2:...>"),
        ("/kick", [name]) => Ok(Command::Kick { name: name.to_string(), ban: false }),
        ("/ban", [name]) => Ok(Command::Kick { name: name.to_string(), ban: true }),
        ("/kick" | "/ban", _) => usage("/kick <name> | /ban <name>"),
        ("/approve", [name]) => Ok(Command::Approve { name: name.to_string(), allow: true }),
        ("/deny", [name]) => Ok(Command::Approve { name: name.to_string(), allow: false }),
        ("/approve" | "/deny", _) => usage("/approve <name> | /deny <name>"),
        ("/who", _) => Ok(Command::Who),
        ("/verify", [name]) => Ok(Command::Verify { name: name.to_string(), confirm: false }),
        ("/verify", [name, "ok"]) => Ok(Command::Verify { name: name.to_string(), confirm: true }),
        ("/verify", _) => usage("/verify <name> [ok]"),
        ("/doctor", _) => Ok(Command::Doctor),
        ("/send", ["--as-is", _, ..]) => {
            let path = tail["--as-is".len()..].trim_start().to_string();
            Ok(Command::SendFile { path, as_is: true })
        }
        ("/send", [_, ..]) => Ok(Command::SendFile { path: tail.to_string(), as_is: false }),
        ("/send", _) => usage("/send [--as-is] <path>"),
        ("/files", _) => Ok(Command::Files),
        ("/save" | "/cancel", [no, dest @ ..]) => {
            let no = no
                .trim_start_matches('#')
                .parse()
                .map_err(|_| "file number expected".to_string())?;
            if cmd == "/cancel" {
                return Ok(Command::Cancel(no));
            }
            Ok(Command::Save { no, dest: (!dest.is_empty()).then(|| dest.join(" ")) })
        }
        ("/save", _) => usage("/save <n> [path]"),
        ("/cancel", _) => usage("/cancel <n>"),
        ("/call" | "/vc", _) => Ok(Command::Call),
        ("/hangup" | "/leave", _) => Ok(Command::Hangup),
        ("/mute" | "/unmute", _) => Ok(Command::Mute),
        ("/ptt", _) => Ok(Command::Ptt),
        ("/echotest" | "/echo", _) => Ok(Command::EchoTest),
        ("/devices", _) => Ok(Command::Devices),
        ("/mic", [_, ..]) => Ok(Command::Mic(tail.to_string())),
        ("/speaker", [_, ..]) => Ok(Command::Speaker(tail.to_string())),
        ("/mic" | "/speaker", _) => usage("/mic <n|name|default>  (see /devices)"),
        ("/volume", [name, pct]) => {
            let percent = pct.trim_end_matches('%').parse().ok().filter(|p| *p <= 400);
            let percent = percent.ok_or("volume is a percentage, 0 to 400")?;
            Ok(Command::Volume { name: name.to_string(), percent })
        }
        ("/volume", _) => usage("/volume <name> <0-200>"),
        ("/radio", []) => Ok(Command::Radio),
        ("/radio", _) => usage("/radio"),
        ("/nuke", []) => Ok(Command::Nuke { all: false }),
        ("/nuke", ["all"]) => Ok(Command::Nuke { all: true }),
        ("/nuke", _) => usage("/nuke [all]"),
        ("/reply" | "/r", _) => match target()? {
            (_, t) if t.is_empty() => usage("/reply [#N] <text>"),
            (id, text) => Ok(Command::Reply { id, text }),
        },
        ("/react", _) => match target()? {
            (_, t) if t.is_empty() => usage("/react [#N] <emoji>"),
            (id, emoji) => Ok(Command::React { id, emoji }),
        },
        ("/edit", _) => match target()? {
            (_, t) if t.is_empty() => usage("/edit [#N] <new text>"),
            (id, text) => Ok(Command::Edit { id, text }),
        },
        ("/delete", _) => match target()? {
            (id, t) if t.is_empty() => Ok(Command::Delete { id }),
            _ => usage("/delete [#N]"),
        },
        ("/ttl", [time, _, ..]) => {
            let ttl = duration(time).and_then(|t| u32::try_from(t).ok()).filter(|t| *t > 0);
            let ttl_secs = ttl.ok_or("a time like 30s or 5m comes first")?;
            Ok(Command::Timed { ttl_secs, text: tail[time.len()..].trim().to_string() })
        }
        ("/ttl", _) => usage("/ttl 30s <text>"),
        ("/ids", _) => Ok(Command::Ids),
        ("/find", _) => Ok(Command::Find(tail.to_string())),
        ("/copy", []) => Ok(Command::Copy(None)),
        ("/copy", [n]) => {
            let id = n.trim_start_matches('#').parse().map_err(|_| "message number expected")?;
            Ok(Command::Copy(Some(id)))
        }
        ("/copy", _) => usage("/copy [#N]"),
        ("/go", [_, ..]) => Ok(Command::Go(tail.to_string())),
        ("/go", _) => usage("/go <room>"),
        ("/hide", []) => Ok(Command::Hide),
        ("/hide", ["after", t]) => {
            let secs = if *t == "off" { Some(0) } else { duration(t) };
            secs.map(Command::HideAfter).ok_or("a time like 5m, or off".into())
        }
        ("/hide", _) => usage("/hide | /hide after 5m | /hide after off"),
        ("/mouse", _) => Ok(Command::Mouse),
        ("/notify", [m @ ("off" | "mentions" | "all")]) => Ok(Command::Notify(m.to_string())),
        ("/notify", _) => usage("/notify off|mentions|all"),
        _ => Err(format!("unknown command {cmd} (try /help)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses() {
        assert_eq!(parse("hello").unwrap(), Command::Say("hello".into()));
        assert_eq!(
            parse("/room new war room --any-member --grace 30").unwrap(),
            Command::RoomNew {
                name: "war room".into(),
                kill_mode: KillMode::AnyMember,
                grace_secs: 30,
                opts: RoomOpts::default(),
            }
        );
        assert_eq!(
            parse("/alias new ghost -e").unwrap(),
            Command::AliasNew { name: "ghost".into(), ephemeral: true }
        );
        assert_eq!(parse("/nuke all").unwrap(), Command::Nuke { all: true });
        assert_eq!(
            parse("/send --as-is  ~/My  cat.heic").unwrap(),
            Command::SendFile { path: "~/My  cat.heic".into(), as_is: true }
        );
        assert_eq!(
            parse("/send ~/My  Docs/a.pdf").unwrap(),
            Command::SendFile { path: "~/My  Docs/a.pdf".into(), as_is: false }
        );
        assert_eq!(parse("/save #3").unwrap(), Command::Save { no: 3, dest: None });
        assert_eq!(
            parse("/mic MacBook Pro Microphone").unwrap(),
            Command::Mic("MacBook Pro Microphone".into())
        );
        assert!(parse("/speaker").is_err());
        assert_eq!(
            parse("/save 2 /tmp/x").unwrap(),
            Command::Save { no: 2, dest: Some("/tmp/x".into()) }
        );
        assert!(parse("/room new").is_err());
        assert!(parse("/room new x --typo").is_err(), "not silently part of the name");
        assert!(parse("/grace --x").is_err());
    }

    #[test]
    fn room_options_and_times() {
        let c = parse("/room new x --ttl 5m --max-age 2h --reconnect --approve --announce");
        let opts = RoomOpts {
            announce_only: true,
            ttl_secs: Some(300),
            max_age_secs: Some(7200),
            resume: true,
            approve: true,
        };
        assert!(matches!(c.unwrap(), Command::RoomNew { opts: o, .. } if o == opts));
        assert_eq!(
            parse("/invite --uses 3 --ttl 1d").unwrap(),
            Command::Invite { ttl_secs: Some(86400), uses: Some(3) }
        );
        assert!(parse("/invite --uses").is_err());
        for bad in ["", "m", "5x", "-1", "99999999999999999999s", "18446744073709551615h"] {
            assert_eq!(duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn message_commands_take_an_optional_number() {
        assert_eq!(
            parse("/reply #12 two  spaces\nand a line").unwrap(),
            Command::Reply { id: 12, text: "two  spaces\nand a line".into() }
        );
        assert_eq!(parse("/r yes").unwrap(), Command::Reply { id: 0, text: "yes".into() });
        assert_eq!(parse("/react 👍").unwrap(), Command::React { id: 0, emoji: "👍".into() });
        assert_eq!(parse("/delete #4").unwrap(), Command::Delete { id: 4 });
        assert!(parse("/delete everything").is_err());
        assert!(parse("/edit #x hi").is_err());
        assert_eq!(
            parse("/ttl 30s bye now").unwrap(),
            Command::Timed { ttl_secs: 30, text: "bye now".into() }
        );
    }

    #[test]
    fn finds_invites_in_links() {
        for s in ["cx1:abc", "commx:cx1:abc", "https://1.2.3.4:4701/#cx1:abc"] {
            assert_eq!(parse(&format!("/join {s}")).unwrap(), Command::Join("cx1:abc".into()));
        }
    }

    #[test]
    fn every_listed_name_is_a_command() {
        for n in NAMES {
            let e = parse(n).err().unwrap_or_default();
            assert!(!e.starts_with("unknown"), "{n}");
        }
        assert!(NAMES.is_sorted());
    }
}
