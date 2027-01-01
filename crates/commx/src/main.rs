//! commx: terminal client for the commx daemon.

// Every freed heap block is wiped, so plaintext doesn't outlive its use.
#[global_allocator]
static ALLOC: commx_core::secmem::ZeroizingAlloc = commx_core::secmem::ZeroizingAlloc;

mod app;
mod cli;
mod commands;
mod daemon;
mod input;
mod text;
mod ui;

use commx_voice as voice;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use commx_core::ipc::{IpcEvent, IpcRequest};
use commx_core::local_ipc::{self, Writer};
use commx_core::secmem::ZLines;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableFocusChange, DisableMouseCapture, EnableBracketedPaste,
    EnableFocusChange, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton,
    MouseEventKind,
};
use ratatui::crossterm::execute;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use app::{App, Effect};
use daemon::{Daemon, Way};
use ratatui::crossterm::event::{
    KeyboardEnhancementFlags, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use std::collections::VecDeque;
use std::io::Write;
use std::time::Instant;
use ui::Theme;

/// What the audio devices are open for.
#[derive(Clone, PartialEq, Debug)]
enum AudioFor {
    Call(String),
    Echo,
}

const ECHO_DELAY: Duration = Duration::from_millis(1000);
const ECHO_NAME: &str = "you (echo)";
/// An invite stays on the clipboard this long.
const CLIPBOARD: Duration = Duration::from_secs(60);

#[derive(Parser)]
#[command(name = "commx", version, about = "private P2P chat — terminal client")]
struct Args {
    /// If commxd isn't running, start it over Tor: nobody learns your IP
    /// address. Without this or --direct, commx asks.
    #[arg(long, conflicts_with = "direct")]
    tor: bool,
    /// If commxd isn't running, start it without Tor: everyone in a room can
    /// learn your IP address.
    #[arg(long)]
    direct: bool,
    /// commxd control endpoint: socket path, or pipe name on Windows [default: per data dir]
    #[arg(long)]
    socket: Option<String>,
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// dark, light, mono (no colors), or plain (for screen readers) [default: dark, or mono
    /// if NO_COLOR is set]
    #[arg(long, value_parser = Theme::parse)]
    theme: Option<Theme>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Panic button: destroy every room on this node right now.
    Nuke,
    /// Start with this invite (cx1:, cx2:, or a commx: link) ready to join.
    Join { invite: String },
    /// Send one message, and wait until it's in the room.
    Send {
        /// Room name, or the start of its id.
        room: String,
        /// The message; `-` reads it from stdin.
        #[arg(required = true)]
        text: Vec<String>,
    },
    /// Print messages as they arrive.
    Tail {
        room: Option<String>,
        /// One JSON event per line.
        #[arg(long)]
        json: bool,
    },
    /// Print this node's rooms.
    Status {
        #[arg(long)]
        json: bool,
    },
}

async fn send(w: &mut Writer, req: &IpcRequest) -> Result<()> {
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    for (step, err) in commx_core::secmem::harden_process() {
        eprintln!("commx: hardening failed: {step}: {err}");
    }
    let args = Args::parse();
    let endpoint = args.socket.clone().unwrap_or_else(|| {
        let dir = args.data_dir.clone().unwrap_or_else(commx_core::default_data_dir);
        local_ipc::default_endpoint(&dir)
    });
    let way = match (args.tor, args.direct) {
        (true, _) => Some(Way::Tor),
        (_, true) => Some(Way::Direct),
        _ => None,
    };
    let daemon = Daemon { endpoint, data_dir: args.data_dir, socket: args.socket, way };
    let mut invite = None;
    if let Some(Cmd::Join { invite: code }) = &args.cmd {
        let found = commands::invite_in(code).context("that isn't a commx invite")?;
        invite = Some(found.to_string());
    }
    // Scripts, and a panic button, have nothing to do on one without rooms.
    let (r, mut w) = match &args.cmd {
        None | Some(Cmd::Join { .. }) => daemon.find_or_start(invite.as_deref()).await?,
        Some(_) => daemon.find().await?,
    };

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<IpcEvent>();
    tokio::spawn(async move {
        let mut lines = ZLines::new(r, 4 * 1024 * 1024);
        while let Ok(Some(line)) = lines.next_line().await {
            if let Ok(ev) = serde_json::from_slice(&line) {
                if ev_tx.send(ev).is_err() {
                    break;
                }
            }
        }
    });

    if way.is_some() {
        daemon::check(way, &cli::rooms(&mut w, &mut ev_rx).await?)?;
    }
    match args.cmd {
        None | Some(Cmd::Join { .. }) => {}
        Some(Cmd::Send { room, text }) => {
            return cli::send(&mut w, &mut ev_rx, &room, &text).await;
        }
        Some(Cmd::Tail { room, json }) => {
            return cli::tail(&mut w, &mut ev_rx, room.as_deref(), json).await;
        }
        Some(Cmd::Status { json }) => {
            let ev = cli::rooms(&mut w, &mut ev_rx).await?;
            if json {
                println!("{}", serde_json::to_string(&ev)?);
            } else if let IpcEvent::Status { alias, listen, rooms, .. } = ev {
                println!("alias: {}\nlisten: {listen}", alias.as_deref().unwrap_or("none"));
                for r in rooms {
                    println!("#{} [{}] {}", r.name, &r.room_id[..8], r.members.join(", "));
                }
            }
            return Ok(());
        }
        Some(Cmd::Nuke) => {
            send(&mut w, &IpcRequest::Nuke { room_id: None }).await?;
            loop {
                match tokio::time::timeout(Duration::from_secs(5), ev_rx.recv()).await {
                    Ok(Some(IpcEvent::Ok { msg })) => {
                        println!("{msg}");
                        return Ok(());
                    }
                    Ok(Some(IpcEvent::Nuked { name, .. })) => println!("nuked #{name}"),
                    Ok(Some(_)) => {}
                    _ => bail!("daemon didn't confirm"),
                }
            }
        }
    }
    let theme = args.theme.unwrap_or_else(|| {
        // https://no-color.org: any value but an empty one.
        let mono = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        if mono {
            Theme::Mono
        } else {
            Theme::Dark
        }
    });

    // Keys come from a blocking thread; crossterm's reader isn't async.
    let (key_tx, mut key_rx) = mpsc::unbounded_channel::<Event>();
    std::thread::spawn(move || {
        while let Ok(ev) = event::read() {
            if key_tx.send(ev).is_err() {
                break;
            }
        }
    });

    send(&mut w, &IpcRequest::Status).await?;
    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste, EnableFocusChange);
    let mut app = App::new();
    if let Some(code) = invite {
        app.input.set(format!("/join {code}"));
    }
    let mut wipe_clipboard: Option<Instant> = None;
    // Hold-to-talk needs key-release events: native on Windows, and via the
    // kitty keyboard protocol on terminals that support it.
    app.release_keys = cfg!(windows)
        || ratatui::crossterm::terminal::supports_keyboard_enhancement().unwrap_or(false);
    let pushed_flags = !cfg!(windows)
        && app.release_keys
        && ratatui::crossterm::execute!(
            std::io::stdout(),
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::REPORT_EVENT_TYPES)
        )
        .is_ok();
    // Refresh status (tor bootstrap, keep-awake) periodically.
    let mut refresh = tokio::time::interval(Duration::from_secs(3));
    // Encoded microphone frames from the audio thread.
    let (mic_tx, mut mic_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let mut engine: Option<(AudioFor, voice::VoiceEngine)> = None;
    // Don't retry opening devices for a target that just failed.
    let mut audio_failed: Option<AudioFor> = None;
    // Echo test: our own frames, replayed after a delay.
    let mut echo_q: VecDeque<(Instant, u64, Vec<u8>)> = VecDeque::new();
    let mut echo_seq = 0u64;
    // Meters and echo playout while audio is running.
    let mut audio_tick = tokio::time::interval(Duration::from_millis(100));
    let mut redraw = true;
    let mut size = ratatui::layout::Rect::default();
    let result: Result<()> = async {
        loop {
            if redraw {
                terminal.draw(|f| {
                    size = f.area();
                    ui::draw(f, &mut app, theme);
                })?;
            }
            redraw = true;
            let mut reqs = tokio::select! {
                _ = refresh.tick() => {
                    if wipe_clipboard.is_some_and(|t| t.elapsed() >= CLIPBOARD) {
                        wipe_clipboard = None;
                        // A space: some terminals ignore an empty clipboard.
                        copy(" ");
                    }
                    let mut v = vec![IpcRequest::Status];
                    if let Some(r) = app.current().filter(|_| app.show_files) {
                        v.push(IpcRequest::Files { room_id: r.room_id.clone() });
                    }
                    v
                }
                _ = audio_tick.tick() => {
                    let was = (app.hidden, app.talking);
                    app.tick(Instant::now());
                    match &engine {
                        Some((target, e)) => {
                            if *target == AudioFor::Echo {
                                while echo_q.front().is_some_and(|(t, ..)| t.elapsed() >= ECHO_DELAY) {
                                    let (_, seq, pkt) = echo_q.pop_front().unwrap();
                                    e.push(ECHO_NAME, seq, pkt);
                                }
                            }
                            app.mic_level = e.mic_level();
                            app.speaking = e.speaking();
                            app.quality = e.quality();
                            for (name, v) in &app.volumes {
                                e.set_volume(name, *v);
                            }
                        }
                        None => redraw = was != (app.hidden, app.talking),
                    }
                    Vec::new()
                }
                ev = ev_rx.recv() => match ev {
                    Some(IpcEvent::VoiceIn { room_id, from, seq, opus }) => {
                        redraw = false;
                        if let (Some((AudioFor::Call(r), e)), Ok(pkt)) = (&engine, hex::decode(&opus)) {
                            if *r == room_id {
                                e.push(&from, seq, pkt);
                            }
                        }
                        Vec::new()
                    }
                    Some(ev) => app.on_event(ev),
                    None => bail!("daemon connection closed"),
                },
                Some(pkt) = mic_rx.recv() => {
                    redraw = false;
                    match &engine {
                        Some((AudioFor::Call(room_id), _)) => {
                            vec![IpcRequest::VoiceOut { room_id: room_id.clone(), opus: hex::encode(pkt) }]
                        }
                        Some((AudioFor::Echo, _)) => {
                            echo_seq += 1;
                            echo_q.push_back((Instant::now(), echo_seq, pkt));
                            Vec::new()
                        }
                        None => Vec::new(),
                    }
                }
                Some(ev) = key_rx.recv() => on_input(&mut app, ev, size),
            };
            // Audio follows the daemon's roster (or the echo test): open the
            // chosen devices when needed, close them (dropping all buffered
            // audio) when not, and reopen if the device choice changed.
            let want = match app.call_room() {
                Some(r) => Some(AudioFor::Call(r)),
                None if app.echo => Some(AudioFor::Echo),
                None => None,
            };
            if want.is_none() || want != audio_failed {
                audio_failed = None;
            }
            // Unplugged mid-call: carry on with whatever is still there.
            if let Some(b) = engine.as_ref().and_then(|(_, e)| e.broken()) {
                engine = None;
                let (what, chosen) = match b {
                    voice::Broken::Mic => ("microphone", app.devices.mic.take()),
                    voice::Broken::Speaker => ("speakers", app.devices.speaker.take()),
                };
                let which = chosen.map_or_else(String::new, |n| format!(" ({n})"));
                app.notify(
                    format!("the {what}{which} went away; switching to the system default"),
                    true,
                );
            }
            let stale = engine.as_ref().is_some_and(|(t, e)| Some(t) != want.as_ref() || e.devices != app.devices);
            if stale || (engine.is_none() && want.is_some() && audio_failed.is_none()) {
                engine = None;
                echo_q.clear();
                if let Some(target) = want {
                    match voice::VoiceEngine::start(mic_tx.clone(), !app.mic_open(), app.devices.clone()) {
                        Ok(e) => engine = Some((target, e)),
                        Err(e) => {
                            app.on_event(IpcEvent::Error { msg: format!("audio: {e:#}") });
                            match &target {
                                AudioFor::Call(room_id) => reqs.push(IpcRequest::Hangup { room_id: room_id.clone() }),
                                AudioFor::Echo => app.echo = false,
                            }
                            audio_failed = Some(target);
                        }
                    }
                }
            }
            if let Some((_, e)) = &engine {
                e.set_muted(!app.mic_open());
            } else {
                app.mic_level = 0.0;
                app.speaking.clear();
                app.quality.clear();
            }
            for cue in std::mem::take(&mut app.cues) {
                if let Some((AudioFor::Call(_), e)) = &engine {
                    e.play(cue);
                }
            }
            for effect in std::mem::take(&mut app.effects) {
                match effect {
                    Effect::Alert => alert(),
                    Effect::Copy { text, clear_later } => {
                        copy(&text);
                        wipe_clipboard = clear_later.then(Instant::now);
                    }
                    Effect::Mouse(true) => drop(execute!(std::io::stdout(), EnableMouseCapture)),
                    Effect::Mouse(false) => drop(execute!(std::io::stdout(), DisableMouseCapture)),
                }
            }
            for req in reqs {
                send(&mut w, &req).await?;
            }
            if app.quit {
                // Nobody is left to talk.
                if let Some(room_id) = app.call_room() {
                    send(&mut w, &IpcRequest::Hangup { room_id }).await?;
                }
                return Ok(());
            }
        }
    }
    .await;
    if wipe_clipboard.is_some() {
        copy(" ");
    }
    let _ =
        execute!(std::io::stdout(), DisableMouseCapture, DisableFocusChange, DisableBracketedPaste);
    if pushed_flags {
        let _ = ratatui::crossterm::execute!(std::io::stdout(), PopKeyboardEnhancementFlags);
    }
    ratatui::restore();
    if let ([_, ..], Ok(())) = (&*app.rooms, &result) {
        let names: Vec<_> = app.rooms.iter().map(|r| format!("#{}", r.name)).collect();
        println!("Still in {}. `commx` opens it again, `commx nuke` ends it.", names.join(", "));
    }
    result
}

/// Write straight to the terminal, between frames.
fn escape(seq: &str) {
    let mut out = std::io::stdout();
    let _ = out.write_all(seq.as_bytes()).and_then(|_| out.flush());
}

/// Ask the terminal to set the clipboard (OSC 52; works over ssh too).
fn copy(text: &str) {
    escape(&format!("\x1b]52;c;{}\x07", text::base64(text.as_bytes())));
}

/// Bell, plus a desktop notification where the terminal knows OSC 9. It says
/// nothing about who or what: it may show on a locked screen.
fn alert() {
    escape("\x07\x1b]9;commx: something new\x07");
}

fn on_input(app: &mut App, ev: Event, size: ratatui::layout::Rect) -> Vec<IpcRequest> {
    let now = Instant::now();
    let k = match ev {
        Event::Key(k) => k,
        Event::Paste(text) => {
            app.touched(now);
            app.paste(&text);
            return Vec::new();
        }
        Event::FocusGained | Event::FocusLost => {
            app.focused = matches!(ev, Event::FocusGained);
            // The release will go to another window.
            if !app.focused {
                app.stop_talking();
            }
            return Vec::new();
        }
        Event::Mouse(m) if !app.hidden => {
            app.touched(now);
            match m.kind {
                MouseEventKind::ScrollUp => app.scroll += 3,
                MouseEventKind::ScrollDown => app.scroll = app.scroll.saturating_sub(3),
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(i) = ui::room_at(m.column, m.row, size) {
                        if i <= app.rooms.len() {
                            app.select(i);
                        }
                    }
                }
                _ => {}
            }
            return Vec::new();
        }
        _ => return Vec::new(),
    };
    app.touched(now);
    if k.kind == KeyEventKind::Release {
        // Whatever was typed while it was held.
        if app.talking && k.code == KeyCode::Char(' ') {
            app.ptt_key(false, now);
        }
        return Vec::new();
    }
    // Push-to-talk: hold Space with an empty input (see App::ptt_key).
    if app.ptt
        && !app.hidden
        && app.secret.is_none()
        && app.input.is_empty()
        && k.code == KeyCode::Char(' ')
        && k.modifiers.is_empty()
    {
        app.ptt_key(true, now);
        return Vec::new();
    }
    let held = k.kind == KeyEventKind::Repeat;
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    let alt = k.modifiers.contains(KeyModifiers::ALT);
    // AltGr arrives as Ctrl+Alt on Windows, and types characters.
    let plain = ctrl == alt;
    let room = app.current().map(|r| r.room_id.clone()).unwrap_or_default();
    match k.code {
        KeyCode::Char('c' | 'q') if ctrl && !alt => app.quit = true,
        KeyCode::Char('x') if ctrl && !alt && !held => return app.panic_key(now),
        KeyCode::Enter | KeyCode::Char('\n') | KeyCode::Char('j')
            if (alt
                || k.modifiers.contains(KeyModifiers::SHIFT)
                || k.code == KeyCode::Char('j') && ctrl)
                && app.secret.is_none()
                && !app.hidden =>
        {
            app.input.insert("\n")
        }
        // Holding Enter down mustn't confirm things.
        KeyCode::Enter if !held => return app.submit(),
        KeyCode::Backspace if ctrl || alt => app.input.delete_word(),
        KeyCode::Backspace => app.input.backspace(),
        KeyCode::Delete => app.input.delete(),
        KeyCode::Left if ctrl || alt => app.input.word_left(),
        KeyCode::Right if ctrl || alt => app.input.word_right(),
        KeyCode::Left => app.input.left(),
        KeyCode::Right => app.input.right(),
        KeyCode::Home => app.input.home(),
        KeyCode::End => app.input.end(),
        KeyCode::Char(c) if ctrl && !alt => match c {
            'a' => app.input.home(),
            'e' => app.input.end(),
            'b' => app.input.left(),
            'f' => app.input.right(),
            'w' => app.input.delete_word(),
            'u' => app.input.delete_to_start(),
            'k' => app.input.delete_to_end(),
            'd' => app.input.delete(),
            _ => {}
        },
        KeyCode::Char(c) if plain => app.input.insert(c.encode_utf8(&mut [0; 4])),
        // Everything below would show or change something behind the cover.
        _ if app.hidden => {}
        KeyCode::Char(c) if alt => match c {
            '0'..='9' => app.select(c as usize - '0' as usize),
            'b' => app.input.word_left(),
            'f' => app.input.word_right(),
            _ => {}
        },
        KeyCode::Esc => {
            if app.qr.take().is_some() {
            } else if app.secret.take().is_some() {
                app.input.clear();
                app.place_input();
            } else if app.find.take().is_none() {
                app.scroll = 0;
            }
        }
        KeyCode::Up if alt => app.cycle(false),
        KeyCode::Down if alt => app.cycle(true),
        KeyCode::Up if app.secret.is_none() => app.input.up(&room),
        KeyCode::Down if app.secret.is_none() => app.input.down(&room),
        KeyCode::Tab => app.tab(),
        KeyCode::BackTab => app.cycle(false),
        KeyCode::PageUp => app.scroll += (app.page / 2).max(1),
        KeyCode::PageDown => app.scroll = app.scroll.saturating_sub((app.page / 2).max(1)),
        _ => {}
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyEvent;

    fn press(app: &mut App, code: KeyCode, m: KeyModifiers) -> Vec<IpcRequest> {
        on_input(app, Event::Key(KeyEvent::new(code, m)), Default::default())
    }

    #[test]
    fn modifiers_do_not_type() {
        let mut app = App::new();
        press(&mut app, KeyCode::Char('a'), KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('l'), KeyModifiers::CONTROL);
        press(&mut app, KeyCode::Char('z'), KeyModifiers::ALT);
        press(&mut app, KeyCode::Char('@'), KeyModifiers::CONTROL | KeyModifiers::ALT);
        press(&mut app, KeyCode::Char('B'), KeyModifiers::SHIFT);
        assert_eq!(app.input.text(), "a@B", "AltGr types, Ctrl and Alt alone don't");
    }

    #[test]
    fn line_breaks_and_enter() {
        let mut app = App::new();
        app.input.insert("a");
        press(&mut app, KeyCode::Enter, KeyModifiers::ALT);
        press(&mut app, KeyCode::Char('j'), KeyModifiers::CONTROL);
        press(&mut app, KeyCode::Char('j'), KeyModifiers::NONE);
        assert_eq!(app.input.text(), "a\n\nj");
        press(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        assert!(app.input.is_empty());
    }

    #[test]
    fn nothing_leaks_while_hidden() {
        let mut app = App::new();
        app.hidden = true;
        app.qr = None;
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        press(&mut app, KeyCode::Up, KeyModifiers::NONE);
        press(&mut app, KeyCode::Char('1'), KeyModifiers::ALT);
        assert!(app.hidden && app.input.is_empty() && app.sel == 0);
        press(&mut app, KeyCode::Char('x'), KeyModifiers::CONTROL);
        let r = press(&mut app, KeyCode::Char('x'), KeyModifiers::CONTROL);
        assert_eq!(r.len(), 1, "the panic key still works");
    }

    fn holding_space() -> App {
        let mut app = App::new();
        (app.ptt, app.release_keys) = (true, true);
        press(&mut app, KeyCode::Char(' '), KeyModifiers::NONE);
        assert!(app.mic_open());
        app
    }

    #[test]
    fn letting_go_of_space_ends_the_talk_whatever_was_typed() {
        let mut app = holding_space();
        press(&mut app, KeyCode::Char('x'), KeyModifiers::NONE);
        let mut up = KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE);
        up.kind = KeyEventKind::Release;
        on_input(&mut app, Event::Key(up), Default::default());
        app.tick(Instant::now() + Duration::from_secs(1));
        assert!(!app.mic_open() && app.input.text() == "x");
        // A space in a sentence is just that.
        press(&mut app, KeyCode::Char(' '), KeyModifiers::NONE);
        on_input(&mut app, Event::Key(up), Default::default());
        assert!(!app.mic_open() && app.input.text() == "x ");
    }

    #[test]
    fn switching_windows_ends_the_talk() {
        let mut app = holding_space();
        on_input(&mut app, Event::FocusLost, Default::default());
        app.tick(Instant::now());
        assert!(!app.mic_open());
        let mut app = holding_space();
        app.tick(Instant::now() + Duration::from_secs(61));
        assert!(!app.mic_open(), "even if we never hear of it");
    }
}
