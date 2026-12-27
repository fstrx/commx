//! Local control socket for the TUI. Only the same unix user may connect.

use anyhow::{anyhow, bail, Result};
use commx_core::identity::Identity;
use commx_core::invite::{password_key, MIN_PASSWORD_CHARS};
use commx_core::ipc::{history_pages, IpcEvent, IpcRequest};
use commx_core::local_ipc::{Listener, Reader, Writer};
use commx_core::secmem::ZLines;
use commx_core::text::{valid_alias, MAX_ALIAS};
use commx_core::{keystore, parse_room_id, room_id_hex, RoomId};
use rand::{rngs::OsRng, RngCore};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use unicode_security::MixedScript;
use zeroize::Zeroizing;

use crate::files::{take_handed, FileState};
use crate::net;
use crate::state::{lock, Events, Room, Shared};
use cxn::supervise::io_backoff;
use cxn::transport::{Endpoint, Transport};

const MAX_LINE: usize = 64 * 1024;
/// Requests one client may have waiting (a second of voice is 50).
const QUEUE: usize = 512;

/// Where control clients come from. Shared so a supervised restart of the
/// accept loop picks up the same source.
#[derive(Clone)]
pub enum ControlSource {
    Listener(Arc<tokio::sync::Mutex<Listener>>),
    InProcess(Arc<tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Reader, Writer)>>>),
}

/// Accept loop for control clients.
pub async fn serve(shared: Shared, transport: Arc<Transport>, source: ControlSource) {
    match source {
        ControlSource::Listener(listener) => {
            let mut listener = listener.lock().await;
            loop {
                // Listener only yields same-user clients.
                let (r, w) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => {
                        io_backoff().await;
                        continue;
                    }
                };
                tokio::spawn(client(shared.clone(), transport.clone(), r, w));
            }
        }
        ControlSource::InProcess(rx) => {
            let mut rx = rx.lock().await;
            // Ends when the embedding app drops its sender (it's shutting down).
            while let Some((r, w)) = rx.recv().await {
                tokio::spawn(client(shared.clone(), transport.clone(), r, w));
            }
            std::future::pending::<()>().await
        }
    }
}

/// The room a request operates on, if any: the fault domain to sacrifice if
/// handling it panics.
fn request_room(req: &IpcRequest) -> Option<RoomId> {
    use IpcRequest::*;
    let id = match req {
        Invite { room_id, .. }
        | Kick { room_id, .. }
        | Lock { room_id, .. }
        | Approve { room_id, .. }
        | Who { room_id }
        | Verify { room_id, .. }
        | React { room_id, .. }
        | Edit { room_id, .. }
        | Delete { room_id, .. }
        | CancelFile { room_id, .. }
        | InvitePassword { room_id, .. }
        | InviteRevoke { room_id }
        | Send { room_id, .. }
        | History { room_id }
        | Nuke { room_id: Some(room_id) }
        | SendFile { room_id, .. }
        | Files { room_id }
        | SaveFile { room_id, .. }
        | Call { room_id }
        | Radio { room_id }
        | Hangup { room_id }
        | VoiceOut { room_id, .. } => room_id,
        _ => return None,
    };
    parse_room_id(id)
}

async fn client(shared: Shared, transport: Arc<Transport>, r: Reader, mut w: Writer) {
    let (tx, mut rx) = mpsc::unbounded_channel::<IpcEvent>();
    let mut sub = lock(&shared).events.subscribe();

    let writer = tokio::spawn(async move {
        loop {
            let mut line = tokio::select! {
                Some(ev) = rx.recv() => Zeroizing::new(serde_json::to_vec(&ev).expect("serialize event")),
                Some(json) = sub.recv() => json,
                else => break,
            };
            line.push(b'\n');
            if w.write_all(&line).await.is_err() {
                break;
            }
        }
    });

    // Requests run one after another, so messages keep their order...
    let (queue, mut queued) = mpsc::channel::<IpcRequest>(QUEUE);
    {
        let (shared, transport, tx) = (shared.clone(), transport.clone(), tx.clone());
        tokio::spawn(async move {
            while let Some(req) = queued.recv().await {
                run(&shared, &transport, req, &tx).await;
            }
        });
    }
    let mut lines = ZLines::new(r, MAX_LINE);
    while let Ok(Some(line)) = lines.next_line().await {
        match serde_json::from_slice::<IpcRequest>(&line) {
            // ...except these. A panic button that waits in line isn't one,
            // and a join can take minutes.
            Ok(req @ (IpcRequest::Nuke { .. } | IpcRequest::Join { .. })) => {
                let (shared, transport, tx) = (shared.clone(), transport.clone(), tx.clone());
                tokio::spawn(async move { run(&shared, &transport, req, &tx).await });
            }
            Ok(req) => {
                if let Err(e) = queue.try_send(req) {
                    let msg = match e {
                        mpsc::error::TrySendError::Full(_) => "busy: too many requests at once",
                        mpsc::error::TrySendError::Closed(_) => break,
                    };
                    let _ = tx.send(IpcEvent::Error { msg: msg.into() });
                }
            }
            Err(e) => {
                let _ = tx.send(IpcEvent::Error { msg: format!("bad request: {e}") });
            }
        }
    }
    writer.abort();
}

/// What went wrong, and what to do about it where we know.
fn explain(e: &anyhow::Error) -> String {
    match e.downcast_ref::<cxn::Problem>() {
        Some(cxn::Problem::NeedsTor) => {
            "that invite is an onion address; start commxd with --tor".into()
        }
        None => format!("{e:#}"),
    }
}

/// Handle one request and report what went wrong.
async fn run(
    shared: &Shared,
    transport: &Arc<Transport>,
    req: IpcRequest,
    tx: &mpsc::UnboundedSender<IpcEvent>,
) {
    // Fault boundary: each request runs in its own task, so a panic is an
    // error reply, not a dead daemon.
    let room = request_room(&req);
    let (s, t, x) = (shared.clone(), transport.clone(), tx.clone());
    let reply = match tokio::spawn(async move { handle(&s, &t, req, &x).await }).await {
        Ok(r) => r,
        Err(_) => {
            if let Some(id) = room {
                lock(shared).contained_fault(&id);
            }
            Err(anyhow!("internal error (contained)"))
        }
    };
    if let Err(e) = reply {
        let _ = tx.send(IpcEvent::Error { msg: explain(&e) });
    }
}

/// Where `/save` writes. A directory gets the (already sanitized) peer file
/// name joined on, re-checked here so that, independently of the receive-side
/// sanitizing, nothing can land outside the directory the user chose.
/// The file at `path` and its name, or one the surrounding app handed over.
fn open_to_send(path: &str) -> Result<(std::fs::File, String)> {
    if let Some(handed) = take_handed(path) {
        return Ok(handed);
    }
    let path = std::path::Path::new(path);
    // Checked before opening: opening a named pipe would hang.
    if !path.is_file() {
        return Err(anyhow!("not a file: {}", path.display()));
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let file = std::fs::File::open(path).map_err(|e| anyhow!("can't open {name}: {e}"))?;
    Ok((file, name))
}

fn save_path(dest: &std::path::Path, name: &str) -> Result<std::path::PathBuf> {
    use std::path::Component;
    if !dest.is_dir() {
        // An explicit file path typed by the local user.
        return Ok(dest.to_path_buf());
    }
    let mut comps = std::path::Path::new(name).components();
    if !matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)) {
        return Err(anyhow!("refusing unsafe file name"));
    }
    let out = dest.join(name);
    if out.parent() != Some(dest) {
        return Err(anyhow!("refusing to write outside {}", dest.display()));
    }
    Ok(out)
}

/// `http://<room addr>/#<invite>`: the invite rides in the fragment, which
/// browsers never send to any server.
fn web_link(d: &crate::state::Daemon, id: &RoomId, code: &str) -> Option<String> {
    let room = d.rooms.get(id)?;
    let web = d.web.as_ref()?;
    Some(format!("{}://{}/#{code}", if web.https { "https" } else { "http" }, room.addr))
}

fn web_cert(d: &crate::state::Daemon) -> Option<String> {
    d.web.as_ref().and_then(|w| w.cert.clone())
}

fn room_arg(s: &str) -> Result<RoomId> {
    parse_room_id(s).ok_or_else(|| anyhow!("bad room id"))
}

fn ok(tx: &mpsc::UnboundedSender<IpcEvent>, msg: impl Into<String>) {
    let _ = tx.send(IpcEvent::Ok { msg: msg.into() });
}

/// Do something in a room.
fn in_room<T>(
    shared: &Shared,
    room_id: &str,
    f: impl FnOnce(&mut Room, &Events) -> Result<T>,
) -> Result<T> {
    let id = room_arg(room_id)?;
    let mut d = lock(shared);
    let ev = d.events.clone();
    f(d.rooms.get_mut(&id).ok_or_else(|| anyhow!("no such room"))?, &ev)
}

/// `/doctor`: what might be wrong here. Asks nobody outside this machine.
async fn doctor(shared: &Shared, transport: &Transport) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let mut say = |ok: bool, s: String| out.push((ok, s));
    let label = transport.label();
    if transport.is_tor() {
        say(label == "tor ready", format!("tor: {label}"));
    } else {
        let addr = transport.advertised();
        // Only proves this machine reaches it; a firewall or router in front
        // may still block others.
        let dial = tokio::net::TcpStream::connect(&addr);
        let up = matches!(tokio::time::timeout(Duration::from_secs(3), dial).await, Ok(Ok(_)));
        say(
            up,
            if up {
                format!("invites point at {addr}, which answers from here; friends outside your network need a port forward or VPN")
            } else {
                format!("invites point at {addr}, but it doesn't answer even from here (--advertise wrong, or a firewall?)")
            },
        );
        let udp = lock(shared).udp_out.is_some();
        say(udp, if udp { "voice can use udp" } else { "no udp: voice uses tcp" }.into());
    }
    let locked = !commx_core::secmem::memory_lock_failed();
    say(
        locked,
        if locked {
            "keys are locked in memory".into()
        } else {
            "keys can't be locked in memory and may reach swap (raise the memlock limit)".into()
        },
    );
    let mut d = lock(shared);
    let probe = d.data_dir.join(".doctor");
    let disk = std::fs::write(&probe, b"").and_then(|()| std::fs::remove_file(&probe));
    say(disk.is_ok(), format!("data folder {} is writable", d.data_dir.display()));
    // Without asking a time server, other people's clocks are the only hint.
    let odd = d.rooms.values().map(|r| r.lines.odd_clocks()).max().unwrap_or(0);
    let all = d.rooms.values().map(|r| r.members.len().saturating_sub(1)).max().unwrap_or(0);
    let clock_ok = odd == 0 || odd * 2 < all;
    say(
        clock_ok,
        if clock_ok {
            "clock agrees with the people you talk to, as far as we can tell".into()
        } else {
            "most people's clocks disagree with yours: yours is probably wrong".into()
        },
    );
    let power = d.power.label();
    say(!power.contains("battery"), power);
    out
}

async fn handle(
    shared: &Shared,
    transport: &Arc<Transport>,
    req: IpcRequest,
    tx: &mpsc::UnboundedSender<IpcEvent>,
) -> Result<()> {
    match req {
        IpcRequest::Status => {
            let _ = tx.send(lock(shared).status());
        }
        IpcRequest::AliasList => {
            let _ = tx.send(lock(shared).alias_list());
        }
        IpcRequest::Unlock { passphrase } => {
            let dir = lock(shared).data_dir.join("aliases");
            // Argon2 is deliberately slow; keep it off the runtime threads.
            let found =
                tokio::task::spawn_blocking(move || keystore::load_all(&dir, &passphrase)).await?;
            let mut d = lock(shared);
            let n =
                found.into_iter().map(|id| d.add_alias(id, false)).filter(|added| *added).count();
            if n == 0 {
                return Err(anyhow!("no new aliases opened with that passphrase"));
            }
            ok(tx, format!("unlocked {n} alias(es)"));
            let _ = tx.send(d.alias_list());
            let _ = tx.send(d.status());
        }
        IpcRequest::AliasNew { name, ephemeral, passphrase } => {
            let name = name.trim().to_string();
            if !valid_alias(&name) || !name.is_single_script() {
                bail!(
                    "an alias is up to {MAX_ALIAS} bytes: letters and digits of one script, and _ - . +"
                );
            }
            if lock(shared).aliases.iter().any(|a| a.id.name == name) {
                return Err(anyhow!("alias '{name}' already loaded"));
            }
            let id = Identity::generate(&name);
            if !ephemeral {
                let pass = passphrase
                    .filter(|p| p.len() >= 8)
                    .ok_or_else(|| anyhow!("passphrase must be 8+ chars"))?;
                let dir = lock(shared).data_dir.join("aliases");
                let secret = id.to_secret();
                tokio::task::spawn_blocking(move || {
                    keystore::save(&dir, &Identity::from_secret(&secret), &pass)
                })
                .await??;
            }
            let mut d = lock(shared);
            d.add_alias(id, ephemeral);
            d.active = Some(d.aliases.len() - 1);
            ok(
                tx,
                format!(
                    "alias '{name}' ready{}",
                    if ephemeral { " (ephemeral, RAM only)" } else { "" }
                ),
            );
            let _ = tx.send(d.alias_list());
            let _ = tx.send(d.status());
        }
        IpcRequest::AliasUse { name } => {
            let mut d = lock(shared);
            let i = d.find_alias(&name)?;
            d.active = Some(i);
            ok(tx, format!("now using '{}'", d.aliases[i].id.name));
            let _ = tx.send(d.status());
        }
        IpcRequest::AliasDelete { name, passphrase } => {
            let passphrase = passphrase.map(Zeroizing::new);
            let (secret, dir, ephemeral) = {
                let d = lock(shared);
                let a = &d.aliases[d.find_alias(&name)?];
                (a.id.to_secret(), d.data_dir.join("aliases"), a.ephemeral)
            };
            let id = Identity::from_secret(&secret);
            let public = id.public();
            let mut what = "forgotten until you unlock it again";
            if ephemeral {
                what = "gone for good";
            } else if let Some(p) = passphrase {
                tokio::task::spawn_blocking(move || keystore::delete(&dir, &id, &p)).await??;
                what = "deleted from this device for good";
            }
            let mut d = lock(shared);
            let active = d.active.map(|i| d.aliases[i].id.public());
            d.aliases.retain(|a| a.id.public() != public);
            d.active = d
                .aliases
                .iter()
                .position(|a| Some(a.id.public()) == active)
                .or((!d.aliases.is_empty()).then_some(0));
            ok(tx, format!("alias '{name}' {what}"));
            let _ = tx.send(d.alias_list());
            let _ = tx.send(d.status());
        }
        IpcRequest::AliasPassphrase { name, old, new } => {
            let (old, new) = (Zeroizing::new(old), Zeroizing::new(new));
            if new.len() < 8 {
                bail!("passphrase must be 8+ chars");
            }
            let (secret, dir) = {
                let d = lock(shared);
                let a = &d.aliases[d.find_alias(&name)?];
                if a.ephemeral {
                    bail!("'{name}' is only in memory; it has no passphrase");
                }
                (a.id.to_secret(), d.data_dir.join("aliases"))
            };
            tokio::task::spawn_blocking(move || {
                keystore::change_passphrase(&dir, &Identity::from_secret(&secret), &old, &new)
            })
            .await??;
            ok(tx, format!("'{name}' has a new passphrase"));
        }
        IpcRequest::RoomNew { name, kill_mode, grace_secs, dm, opts } => {
            // Browsers can't present an onion service key.
            let private = lock(shared).web.is_none();
            let Endpoint { addr, onion } = transport.room_endpoint(private).await?;
            let mut d = lock(shared);
            let id = match d.create_room(&name, kill_mode, grace_secs, dm, &opts, addr) {
                Ok(id) => id,
                Err(e) => {
                    if let Some(o) = onion {
                        transport.release(o.id);
                    }
                    return Err(e);
                }
            };
            if let (Some(o), Some(room)) = (onion, d.rooms.get_mut(&id)) {
                room.onion = Some(o.id);
                room.onion_key = o.client_key;
                // The listener lives exactly as long as the room.
                let (alive, gone) = tokio::sync::oneshot::channel::<()>();
                room.listener = Some(alive);
                let accept = net::accept_loop(
                    shared.clone(),
                    transport.clone(),
                    Arc::new(o.listener),
                    Some(id),
                );
                tokio::spawn(async move {
                    tokio::select! {
                        _ = accept => {}
                        _ = gone => {}
                    }
                });
            }
            if transport.is_tor() {
                ok(tx, "onion address publishing; friends may need ~1 min before /join connects");
            }
            let code = d.make_invite(&id, None, None)?;
            let web_link = web_link(&d, &id, &code);
            let _ = tx.send(IpcEvent::InviteCode {
                room_id: room_id_hex(&id),
                name,
                code,
                web_link,
                web_cert: web_cert(&d),
                reusable: false,
            });
        }
        IpcRequest::Kick { room_id, name, ban } => {
            lock(shared).kick(&room_arg(&room_id)?, &name, ban)?;
            ok(tx, format!("{name} is out{}", if ban { " and can't come back" } else { "" }));
        }
        IpcRequest::Lock { room_id, locked } => {
            lock(shared).set_locked(&room_arg(&room_id)?, locked)?;
        }
        IpcRequest::Approve { room_id, name, allow } => {
            let msg = lock(shared).approve(&room_arg(&room_id)?, &name, allow)?;
            ok(tx, msg);
        }
        IpcRequest::Who { room_id } => {
            let id = room_arg(&room_id)?;
            let list = lock(shared).rooms.get(&id).ok_or_else(|| anyhow!("no such room"))?.who();
            let _ = tx.send(IpcEvent::Who { room_id, list });
        }
        IpcRequest::Verify { room_id, name, confirm } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            let room = d.rooms.get_mut(&id).ok_or_else(|| anyhow!("no such room"))?;
            let m = room
                .members
                .iter()
                .find(|m| m.name == name)
                .ok_or_else(|| anyhow!("no member called '{name}'"))?;
            let me = room.me.public();
            if m.id == me {
                bail!("that's you");
            }
            let number = commx_core::safety::safety_number(&me, &m.id);
            let pk = m.id.sign_pk;
            if confirm {
                room.verified.insert(pk);
            }
            let verified = room.verified.contains(&pk);
            let _ = tx.send(IpcEvent::Verify { room_id, name, number, verified });
        }
        IpcRequest::Doctor => {
            let checks = doctor(shared, transport).await;
            let _ = tx.send(IpcEvent::Doctor { checks });
        }
        IpcRequest::Invite { room_id, ttl_secs, uses } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            let code = d.make_invite(&id, ttl_secs.map(Duration::from_secs), uses)?;
            let name = d.rooms[&id].cfg.name.clone();
            let web_link = web_link(&d, &id, &code);
            let _ = tx.send(IpcEvent::InviteCode {
                room_id,
                name,
                code,
                web_link,
                web_cert: web_cert(&d),
                reusable: false,
            });
        }
        IpcRequest::InvitePassword { room_id, password } => {
            let id = room_arg(&room_id)?;
            let password = Zeroizing::new(password);
            if password.chars().count() < MIN_PASSWORD_CHARS {
                bail!("invite password must be at least {MIN_PASSWORD_CHARS} characters");
            }
            lock(shared).can_pw_invite(&id)?;
            let mut token = [0u8; 16];
            OsRng.fill_bytes(&mut token);
            let key =
                tokio::task::spawn_blocking(move || password_key(&password, &id, &token)).await??;
            let mut d = lock(shared);
            let code = d.install_pw_invite(&id, token, key)?;
            let name = d.rooms[&id].cfg.name.clone();
            let web_link = web_link(&d, &id, &code);
            let _ = tx.send(IpcEvent::InviteCode {
                room_id,
                name,
                code,
                web_link,
                web_cert: web_cert(&d),
                reusable: true,
            });
        }
        IpcRequest::InviteRevoke { room_id } => {
            let id = room_arg(&room_id)?;
            lock(shared).revoke_pw_invite(&id)?;
            ok(tx, "password invite revoked");
        }
        IpcRequest::Join { code, password } => {
            let password = password.map(Zeroizing::new);
            let id = net::join(
                shared.clone(),
                transport.clone(),
                &code,
                password.as_deref().map(|p| p.as_str()),
                |msg| ok(tx, msg),
            )
            .await?;
            ok(tx, format!("joined {}", &room_id_hex(&id)[..8]));
        }
        IpcRequest::Send { room_id, text, reply_to, ttl_secs } => {
            in_room(shared, &room_id, |r, ev| r.send_text(ev, &text, reply_to, ttl_secs))?;
        }
        IpcRequest::React { room_id, id, emoji } => {
            in_room(shared, &room_id, |r, ev| r.react(ev, id, &emoji))?;
        }
        IpcRequest::Edit { room_id, id, text } => {
            in_room(shared, &room_id, |r, ev| r.edit(ev, id, &text))?;
        }
        IpcRequest::Delete { room_id, id } => {
            in_room(shared, &room_id, |r, ev| r.delete(ev, id))?;
        }
        IpcRequest::CancelFile { room_id, no } => {
            in_room(shared, &room_id, |r, ev| r.cancel_file(ev, no))?;
        }
        IpcRequest::History { room_id } => {
            let id = room_arg(&room_id)?;
            let d = lock(shared);
            let lines = d.rooms.get(&id).ok_or_else(|| anyhow!("no such room"))?.lines.all();
            for page in history_pages(&room_id, lines) {
                let _ = tx.send(page);
            }
        }
        IpcRequest::Nuke { room_id: Some(room_id) } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            if !d.rooms.contains_key(&id) {
                return Err(anyhow!("no such room"));
            }
            d.nuke(&id, "nuked by you", true);
        }
        IpcRequest::SendFile { room_id, path } => {
            let id = room_arg(&room_id)?;
            let (file, name) = open_to_send(&path)?;
            ok(tx, format!("sending {name}…"));
            let (shared, tx) = (shared.clone(), tx.clone());
            // Big files take a while; don't block this client's other requests.
            tokio::spawn(async move {
                if let Err(e) = net::send_file(shared, id, file, &name, None).await {
                    let _ = tx.send(IpcEvent::Error { msg: format!("send failed: {e:#}") });
                }
            });
        }
        IpcRequest::Files { room_id } => {
            let id = room_arg(&room_id)?;
            let list =
                lock(shared).rooms.get(&id).ok_or_else(|| anyhow!("no such room"))?.file_list();
            let _ = tx.send(IpcEvent::Files { room_id, list });
        }
        IpcRequest::SaveFile { room_id, no, dest } => {
            let id = room_arg(&room_id)?;
            let (reader, name) = {
                let d = lock(shared);
                let room = d.rooms.get(&id).ok_or_else(|| anyhow!("no such room"))?;
                let e = room
                    .files
                    .values()
                    .find(|e| e.no == no)
                    .ok_or_else(|| anyhow!("no file #{no}"))?;
                if !matches!(e.state, FileState::Ready) {
                    return Err(anyhow!("file #{no} isn't ready ({})", e.info().state));
                }
                (e.reader().ok_or_else(|| anyhow!("file #{no} has no local copy"))?, e.name.clone())
            };
            if let Some((mut out, name)) = take_handed(&dest) {
                tokio::task::spawn_blocking(move || reader.write_to(&mut out)).await??;
                ok(tx, format!("saved #{no} as {name} (decrypted copy — commx can't nuke it)"));
                return Ok(());
            }
            let dest = save_path(std::path::Path::new(&dest), &name)?;
            let out = dest.clone();
            tokio::task::spawn_blocking(move || reader.export(&out)).await??;
            ok(
                tx,
                format!("saved #{no} to {} (decrypted copy — commx can't nuke it)", dest.display()),
            );
        }
        IpcRequest::Call { room_id } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            let ev = d.events.clone();
            let room = d.rooms.get_mut(&id).ok_or_else(|| anyhow!("no such room"))?;
            match room.call_info() {
                Some(c) if c.joined => return Err(anyhow!("you're already in the call")),
                Some(_) => room.set_my_presence(&ev, true)?,
                None => room.start_call(&ev)?,
            }
        }
        IpcRequest::Radio { room_id } => {
            let id = room_arg(&room_id)?;
            lock(shared).radio_handover(&id)?;
        }
        IpcRequest::Hangup { room_id } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            let ev = d.events.clone();
            let room = d.rooms.get_mut(&id).ok_or_else(|| anyhow!("no such room"))?;
            room.set_my_presence(&ev, false)?;
        }
        IpcRequest::VoiceOut { room_id, opus } => {
            let id = room_arg(&room_id)?;
            let opus = Zeroizing::new(hex::decode(opus).map_err(|_| anyhow!("bad voice frame"))?);
            if let Some(room) = lock(shared).rooms.get_mut(&id) {
                room.send_voice(&opus)?;
            }
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugSendFileAs { room_id, path, name } => {
            let id = room_arg(&room_id)?;
            let (file, real) = open_to_send(&path)?;
            net::send_file(shared.clone(), id, file, &real, Some(name)).await?;
            ok(tx, "sent");
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugRaw { room_id, hex, times } => {
            let msg = commx_core::wire::decode(&hex::decode(hex)?)?;
            let msg = Arc::new(msg);
            in_room(shared, &room_id, |r, _| {
                (0..times.unwrap_or(1)).for_each(|_| r.send_all(msg.clone()));
                Ok(())
            })?;
            ok(tx, "sent raw");
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugSubmit { room_id, kind, size } => {
            in_room(shared, &room_id, |r, _| r.debug_submit(&kind, size))?;
            ok(tx, "submitted");
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugFault { scope, room_id } => {
            let mut d = lock(shared);
            match (scope.as_str(), room_id.as_deref().and_then(parse_room_id)) {
                ("ipc", _) => panic!("injected fault: ipc handler"),
                ("tick-task", _) => d.fault = Some(scope),
                (s @ ("wire" | "tick" | "drop"), Some(id)) => {
                    let room = d.rooms.get_mut(&id).ok_or_else(|| anyhow!("no such room"))?;
                    room.fault_armed = Some(match s {
                        "wire" => "wire",
                        "tick" => "tick",
                        _ => "drop",
                    });
                }
                _ => return Err(anyhow!("unknown fault scope")),
            }
            ok(tx, "fault armed");
        }
        IpcRequest::Nuke { room_id: None } => {
            lock(shared).nuke_all("nuked by you");
            ok(tx, "everything nuked");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_path_never_leaves_the_chosen_directory() {
        let dir = std::env::temp_dir();
        assert_eq!(save_path(&dir, "report.pdf").unwrap(), dir.join("report.pdf"));
        for evil in ["../x", "a/b", "/etc/passwd", "..", ".", ""] {
            assert!(save_path(&dir, evil).is_err(), "{evil:?} accepted");
        }
        // An explicit file path is the user's own choice.
        let f = dir.join("definitely-not-a-dir.bin");
        assert_eq!(save_path(&f, "../ignored").unwrap(), f);
    }
}
