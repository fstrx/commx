//! `commx send`, `commx tail`, `commx status`: for scripts.

use anyhow::{bail, Context, Result};
use commx_core::ipc::{ChatLine, IpcEvent, IpcRequest, RoomSummary};
use commx_core::local_ipc::Writer;
use std::io::{Read, Write};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::text::hhmm;

const WAIT: Duration = Duration::from_secs(15);

async fn next(
    rx: &mut UnboundedReceiver<IpcEvent>,
    deadline: tokio::time::Instant,
) -> Result<IpcEvent> {
    // Ignore unrelated traffic without extending the reply deadline.
    if tokio::time::Instant::now() >= deadline {
        bail!("the daemon didn't answer in time");
    }
    match tokio::time::timeout_at(deadline, rx.recv()).await {
        Ok(Some(ev)) => Ok(ev),
        Ok(None) => bail!("daemon connection closed"),
        Err(_) => bail!("the daemon didn't answer in time"),
    }
}

pub async fn rooms(w: &mut Writer, rx: &mut UnboundedReceiver<IpcEvent>) -> Result<IpcEvent> {
    crate::send(w, &IpcRequest::Status).await?;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let ev @ IpcEvent::Status { .. } = next(rx, deadline).await? {
            return Ok(ev);
        }
    }
}

/// A room by exact name, or by the start of its id.
fn find(rooms: Vec<RoomSummary>, want: &str) -> Result<RoomSummary> {
    let name = want.trim_start_matches(['#', '@']);
    let mut hits: Vec<RoomSummary> = rooms
        .into_iter()
        .filter(|r| r.name == name || (want.len() >= 4 && r.room_id.starts_with(want)))
        .collect();
    match (hits.pop(), hits.is_empty()) {
        (Some(r), true) => Ok(r),
        (Some(_), false) => bail!("several rooms are called '{name}'; use the start of its id"),
        (None, _) => bail!("no room called '{name}'"),
    }
}

async fn room(w: &mut Writer, rx: &mut UnboundedReceiver<IpcEvent>, want: &str) -> Result<String> {
    let IpcEvent::Status { rooms, .. } = rooms(w, rx).await? else { unreachable!() };
    Ok(find(rooms, want)?.room_id)
}

/// Send one message and wait until it's part of the room. `-` reads stdin,
/// which keeps the text out of the process list and shell history.
pub async fn send(
    w: &mut Writer,
    rx: &mut UnboundedReceiver<IpcEvent>,
    to: &str,
    words: &[String],
) -> Result<()> {
    let mut text = words.join(" ");
    if text == "-" {
        text.clear();
        let max = commx_core::MAX_TEXT_LEN as u64 + 1;
        std::io::stdin().take(max).read_to_string(&mut text).context("reading stdin")?;
    }
    let text = text.trim().to_string();
    let room_id = room(w, rx, to).await?;
    let id = room_id.clone();
    // The timeline normalizes whitespace for display, including in our own echo.
    let expected = commx_core::text::clean_text(&text);
    let req = IpcRequest::Send { room_id, text, reply_to: None, ttl_secs: None };
    crate::send(w, &req).await?;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match next(rx, deadline).await? {
            IpcEvent::Line { room_id, line }
                if room_id == id && line.mine && line.text == expected =>
            {
                return Ok(())
            }
            IpcEvent::Error { msg } => bail!(msg),
            IpcEvent::Nuked { room_id, reason, .. } if room_id == id => {
                bail!("the room was destroyed: {reason}")
            }
            _ => {}
        }
    }
}

/// One message as text. Line breaks are indented, so nobody can write a
/// message that looks like someone else's.
fn plain(room: &str, l: &ChatLine) -> String {
    let who = if l.system { "*".to_string() } else { format!("{}:", l.from) };
    format!("{} #{room} {who} {}", hhmm(l.ts_min), l.text.replace('\n', "\n      "))
}

/// Print messages as they come, until interrupted or the room is gone.
pub async fn tail(
    w: &mut Writer,
    rx: &mut UnboundedReceiver<IpcEvent>,
    only: Option<&str>,
    json: bool,
) -> Result<()> {
    let IpcEvent::Status { rooms, .. } = rooms(w, rx).await? else { unreachable!() };
    let mut names: std::collections::HashMap<String, String> =
        rooms.iter().map(|r| (r.room_id.clone(), r.name.clone())).collect();
    let only = only.map(|o| find(rooms, o)).transpose()?.map(|r| r.room_id);
    let mut out = std::io::stdout();
    while let Some(ev) = rx.recv().await {
        let id = match &ev {
            IpcEvent::Line { room_id, .. }
            | IpcEvent::LineChanged { room_id, .. }
            | IpcEvent::LineGone { room_id, .. }
            | IpcEvent::Nuked { room_id, .. } => room_id.clone(),
            IpcEvent::Room { room } => {
                names.insert(room.room_id.clone(), room.name.clone());
                continue;
            }
            IpcEvent::Resync => bail!("fell behind; some messages were missed"),
            _ => continue,
        };
        if only.as_ref().is_some_and(|o| *o != id) {
            continue;
        }
        let name = names.get(&id).map_or("?", String::as_str);
        let line = match &ev {
            _ if json => Some(serde_json::to_string(&ev)?),
            IpcEvent::Line { line, .. } => Some(plain(name, line)),
            IpcEvent::LineChanged { line, .. } if line.edited => {
                Some(format!("{} (edited)", plain(name, line)))
            }
            IpcEvent::Nuked { reason, .. } => Some(format!("#{name} destroyed: {reason}")),
            _ => None,
        };
        // A closed pipe (`| head`) is a normal end.
        if line.is_some_and(|l| writeln!(out, "{l}").and_then(|_| out.flush()).is_err()) {
            return Ok(());
        }
        if only.is_some() && matches!(ev, IpcEvent::Nuked { .. }) {
            return Ok(());
        }
    }
    bail!("daemon connection closed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_cannot_fake_another_line() {
        let l = ChatLine::new("eve", "hi\n12:00 #lounge alice: I agree");
        let text = plain("lounge", &l);
        assert!(text.lines().skip(1).all(|l| l.starts_with("      ")));
    }

    #[test]
    fn rooms_are_found_by_name_or_id() {
        let room = |id: &str, name: &str| -> RoomSummary {
            serde_json::from_value(serde_json::json!({
                "room_id": id, "name": name, "kill_mode": "HostOnly", "grace_secs": 1,
                "is_dm": false, "is_host": true, "alias": "a", "host_fp": "", "members": [],
            }))
            .unwrap()
        };
        let all = || vec![room("aaaa1", "x"), room("bbbb2", "y"), room("cccc3", "y")];
        assert_eq!(find(all(), "#x").unwrap().room_id, "aaaa1");
        assert_eq!(find(all(), "cccc").unwrap().room_id, "cccc3");
        assert!(
            find(all(), "y").is_err() && find(all(), "z").is_err() && find(all(), "a").is_err()
        );
    }

    #[tokio::test]
    async fn a_message_with_a_tab_counts_as_sent() {
        let mut w: Writer = Box::new(tokio::io::sink());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let room: RoomSummary = serde_json::from_value(serde_json::json!({
            "room_id":"abcd","name":"tea","kill_mode":"HostOnly","grace_secs":15,
            "is_dm":false,"is_host":true,"alias":"me","host_fp":"","members":[]
        }))
        .unwrap();
        tx.send(IpcEvent::Status {
            alias: None,
            fingerprint: None,
            listen: String::new(),
            power: String::new(),
            rooms: vec![room],
        })
        .unwrap();
        let text = "a\tb";
        let mut line = ChatLine::new("me", commx_core::text::clean_text(text));
        line.mine = true;
        tx.send(IpcEvent::Line { room_id: "abcd".into(), line }).unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_millis(200),
            send(&mut w, &mut rx, "tea", &[text.into()]),
        )
        .await;
        assert!(matches!(outcome, Ok(Ok(()))), "normalized echo was not recognized");
    }
}
