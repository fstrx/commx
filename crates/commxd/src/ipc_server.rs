//! Local control socket for the TUI. Only the same unix user may connect.

use anyhow::{anyhow, bail, Result};
use commx_core::identity::Identity;
use commx_core::invite::{password_key, Invite, MIN_PASSWORD_CHARS};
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
use crate::state::{lock, Client, Room, Shared};
use crate::transfer::send_file;
use cxn::engine::supervise::io_backoff;
use cxn::engine::transport::{Endpoint, Transport};
use cxn::engine::INVITE_TTL;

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
    let (tx, _here) = {
        let mut d = lock(&shared);
        d.came = Some(std::time::Instant::now());
        (d.events.subscribe(), d.clients.clone())
    };
    let queue = tx.clone();
    let writer = tokio::spawn(async move {
        loop {
            let mut line = queue.next().await;
            line.push(b'\n');
            if w.write_all(&line).await.is_err() {
                break;
            }
        }
        queue.close();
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
                    tx.send(IpcEvent::Error { msg: msg.into() });
                }
            }
            Err(e) => {
                tx.send(IpcEvent::Error { msg: format!("bad request: {e}") });
            }
        }
    }
    writer.abort();
    tx.close();
}

/// What went wrong, and what to do about it where we know.
fn explain(e: &anyhow::Error) -> String {
    match e.downcast_ref::<cxn::Problem>() {
        Some(cxn::Problem::NeedsTor) => {
            "that invite is an onion address; start commxd with --tor".into()
        }
        Some(cxn::Problem::Locked) => "the room is locked (/room open first)".into(),
        Some(cxn::Problem::Yourself) => "that's you; /nuke ends the room".into(),
        None => format!("{e:#}"),
    }
}

/// Handle one request and report what went wrong.
async fn run(shared: &Shared, transport: &Arc<Transport>, req: IpcRequest, tx: &Arc<Client>) {
    // Fault boundary: each request runs in its own task, so a panic is an
    // error reply, not a dead daemon.
    let room = request_room(&req);
    let (s, t, x) = (shared.clone(), transport.clone(), tx.clone());
    let reply = match tokio::spawn(async move { handle(&s, &t, req, &x).await }).await {
        Ok(r) => r,
        Err(_) => {
            if let Some(id) = room {
                lock(shared).change(|n| n.fault(&id));
            }
            Err(anyhow!("internal error (contained)"))
        }
    };
    if let Err(e) = reply {
        tx.send(IpcEvent::Error { msg: explain(&e) });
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
    let net = d.node().network(id)?;
    let web = d.web.as_ref()?;
    let here = d.node().transport().advertised();
    let at = if here.is_empty() { net.addr() } else { &here };
    Some(format!("{}://{at}/#{code}", if web.https { "https" } else { "http" }))
}

fn web_cert(d: &crate::state::Daemon) -> Option<String> {
    d.web.as_ref().and_then(|w| w.cert.clone())
}

fn room_arg(s: &str) -> Result<RoomId> {
    parse_room_id(s).ok_or_else(|| anyhow!("bad room id"))
}

fn ok(tx: &Arc<Client>, msg: impl Into<String>) {
    tx.send(IpcEvent::Ok { msg: msg.into() });
}

/// Do something in a room.
fn in_room<T>(shared: &Shared, room_id: &str, f: impl FnOnce(&mut Room) -> Result<T>) -> Result<T> {
    let id = room_arg(room_id)?;
    lock(shared).in_room(&id, f)
}

/// Hand someone the invite they asked for.
fn show_invite(
    d: &crate::state::Daemon,
    id: &RoomId,
    code: String,
    // For how many people and how long; `None`: a password invite.
    limits: Option<(u32, Duration)>,
    tx: &Arc<Client>,
) {
    tx.send(IpcEvent::InviteCode {
        room_id: room_id_hex(id),
        name: d.node().network(id).map(|n| n.config().name.clone()).unwrap_or_default(),
        web_link: web_link(d, id, &code),
        code,
        web_cert: web_cert(d),
        reusable: limits.is_none(),
        uses: limits.map(|l| l.0),
        ttl_secs: limits.map(|l| l.1.as_secs()),
    });
}

fn new_invite(
    d: &mut crate::state::Daemon,
    id: &RoomId,
    ttl: Duration,
    uses: u32,
    tx: &Arc<Client>,
) -> Result<()> {
    let code = d.change(|n| n.make_invite(id, Some(ttl), Some(uses)))?;
    show_invite(d, id, code, Some((uses, ttl)), tx);
    Ok(())
}

/// `/doctor`: what might be wrong here. Asks nobody outside this machine.
async fn doctor(shared: &Shared, transport: &Transport) -> Vec<(bool, String)> {
    let mut out = Vec::new();
    let mut say = |ok: bool, s: String| out.push((ok, s));
    let label = transport.label();
    if transport.is_tor() {
        say(label == "tor ready", format!("tor: {label}"));
    } else {
        // Many routers don't lead back in from the inside, so not that one.
        let addr = transport.at_home();
        // Only proves this machine reaches it; a firewall or router in front
        // may still block others.
        let dial = tokio::net::TcpStream::connect(&addr);
        let up = matches!(tokio::time::timeout(Duration::from_secs(3), dial).await, Ok(Ok(_)));
        let reach = transport.reach();
        if let Some(r) = &reach {
            say(r.v4.is_ok() || r.v6_open, r.to_string());
        }
        say(
            up,
            if up && reach.is_some() {
                format!("{addr} answers from here")
            } else if up {
                format!("invites point at {addr}, which answers from here; friends outside your network need --open-port, a port forward or a VPN")
            } else {
                format!("invites point at {addr}, but it doesn't answer even from here (--advertise wrong, or a firewall?)")
            },
        );
        let udp = lock(shared).node().has_udp();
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
    let odd = d.rooms().map(|(_, c)| c.lines.odd_clocks()).max().unwrap_or(0);
    let all = d.rooms().map(|(n, _)| n.members().len().saturating_sub(1)).max().unwrap_or(0);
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
    tx: &Arc<Client>,
) -> Result<()> {
    match req {
        IpcRequest::Status => {
            tx.send(lock(shared).status());
        }
        IpcRequest::AliasList => {
            tx.send(lock(shared).alias_list());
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
            tx.send(d.alias_list());
            tx.send(d.status());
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
            tx.send(d.alias_list());
            tx.send(d.status());
        }
        IpcRequest::AliasUse { name } => {
            let mut d = lock(shared);
            let i = d.find_alias(&name)?;
            d.active = Some(i);
            ok(tx, format!("now using '{}'", d.aliases[i].id.name));
            tx.send(d.status());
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
            tx.send(d.alias_list());
            tx.send(d.status());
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
            if let Some(onion) = onion {
                d.change(|n| cxn::engine::serve_onion(shared, n, &id, onion));
            }
            if transport.is_tor() {
                ok(tx, "onion address publishing; friends may need ~1 min before /join connects");
            }
            new_invite(&mut d, &id, INVITE_TTL, 1, tx)?;
        }
        IpcRequest::Kick { room_id, name, ban } => {
            let id = room_arg(&room_id)?;
            lock(shared).change(|n| n.kick(&id, &name, ban))?;
            ok(tx, format!("{name} is out{}", if ban { " and can't come back" } else { "" }));
        }
        IpcRequest::Lock { room_id, locked } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            d.change(|n| n.set_locked(&id, locked))?;
            d.room(&id, |r| {
                r.system(if locked { "🔒 no more joins" } else { "🔓 joins are open again" });
                r.emit();
            });
        }
        IpcRequest::Approve { room_id, name, allow } => {
            let id = room_arg(&room_id)?;
            let fp = lock(shared).change(|n| n.answer(&id, &name, allow))?;
            ok(tx, format!("{} {name} [{fp}]", if allow { "let in" } else { "turned away" }));
        }
        IpcRequest::Who { room_id } => {
            let list = in_room(shared, &room_id, |r| Ok(r.who()))?;
            tx.send(IpcEvent::Who { room_id, list });
        }
        IpcRequest::Verify { room_id, name, confirm } => {
            let (number, verified) = in_room(shared, &room_id, |r| {
                let m = r
                    .net
                    .members()
                    .iter()
                    .find(|m| m.name == name)
                    .ok_or_else(|| anyhow!("no member called '{name}'"))?;
                let me = r.net.me().public();
                if m.id == me {
                    bail!("that's you");
                }
                let number = commx_core::safety::safety_number(&me, &m.id);
                let pk = m.id.sign_pk;
                if confirm {
                    r.chat.verified.insert(pk);
                }
                Ok((number, r.chat.verified.contains(&pk)))
            })?;
            tx.send(IpcEvent::Verify { room_id, name, number, verified });
        }
        IpcRequest::Doctor => {
            let checks = doctor(shared, transport).await;
            tx.send(IpcEvent::Doctor { checks });
        }
        IpcRequest::Invite { room_id, ttl_secs, uses } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            let ttl = ttl_secs.map_or(INVITE_TTL, Duration::from_secs);
            new_invite(&mut d, &id, ttl, uses.unwrap_or(1), tx)?;
        }
        IpcRequest::InvitePassword { room_id, password } => {
            let id = room_arg(&room_id)?;
            let password = Zeroizing::new(password);
            if password.chars().count() < MIN_PASSWORD_CHARS {
                bail!("invite password must be at least {MIN_PASSWORD_CHARS} characters");
            }
            lock(shared).node().can_pw_invite(&id)?;
            let mut token = [0u8; 16];
            OsRng.fill_bytes(&mut token);
            let key =
                tokio::task::spawn_blocking(move || password_key(&password, &id, &token)).await??;
            let mut d = lock(shared);
            let (code, replaced) = d.change(|n| n.install_pw_invite(&id, token, key))?;
            d.room(&id, |r| {
                r.system(if replaced {
                    "password invite replaced; the old one no longer works"
                } else {
                    "password invite created"
                })
            });
            show_invite(&d, &id, code, None, tx);
        }
        IpcRequest::InviteRevoke { room_id } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            d.change(|n| n.revoke_pw_invite(&id))?;
            d.room(&id, |r| r.system("password invite revoked"));
            ok(tx, "password invite revoked");
        }
        IpcRequest::Join { code, password } => {
            let password = password.map(Zeroizing::new);
            let invite = Invite::decode(&code)?;
            let me = {
                let d = lock(shared);
                if d.node().network(&invite.room_id).is_some() {
                    bail!("already in that room");
                }
                d.active_identity()?
            };
            let password = password.as_deref().map(|p| p.as_str());
            let waiting = || ok(tx, "waiting for the host to let you in");
            let id = cxn::engine::join(shared, me, invite, password, waiting).await?;
            ok(tx, format!("joined {}", &room_id_hex(&id)[..8]));
        }
        IpcRequest::Send { room_id, text, reply_to, ttl_secs } => {
            in_room(shared, &room_id, |r| r.send_text(&text, reply_to, ttl_secs))?;
        }
        IpcRequest::React { room_id, id, emoji } => {
            in_room(shared, &room_id, |r| r.react(id, &emoji))?;
        }
        IpcRequest::Edit { room_id, id, text } => {
            in_room(shared, &room_id, |r| r.edit(id, &text))?;
        }
        IpcRequest::Delete { room_id, id } => {
            in_room(shared, &room_id, |r| r.delete(id))?;
        }
        IpcRequest::CancelFile { room_id, no } => {
            in_room(shared, &room_id, |r| r.cancel_file(no))?;
        }
        IpcRequest::History { room_id } => {
            in_room(shared, &room_id, |r| {
                for page in history_pages(&room_id, r.chat.lines.all()) {
                    tx.send(page);
                }
                Ok(())
            })?;
        }
        IpcRequest::Nuke { room_id: Some(room_id) } => {
            let id = room_arg(&room_id)?;
            let mut d = lock(shared);
            if d.node().network(&id).is_none() {
                return Err(anyhow!("no such room"));
            }
            d.change(|n| n.end(&id, "nuked by you", true));
        }
        IpcRequest::SendFile { room_id, path, as_is } => {
            let id = room_arg(&room_id)?;
            let (file, name) = open_to_send(&path)?;
            ok(tx, format!("sending {name}…"));
            let (shared, tx) = (shared.clone(), tx.clone());
            // Big files take a while; don't block this client's other requests.
            tokio::spawn(async move {
                tx.send(match send_file(shared, id, file, &name, as_is, None).await {
                    Ok(true) => return,
                    Ok(false) => IpcEvent::SendAnyway { room_id, path, name },
                    Err(e) => IpcEvent::Error { msg: format!("send failed: {e:#}") },
                });
            });
        }
        IpcRequest::Files { room_id } => {
            in_room(shared, &room_id, |r| {
                tx.send(IpcEvent::Files { room_id: room_id.clone(), list: r.file_list() });
                Ok(())
            })?;
        }
        IpcRequest::SaveFile { room_id, no, dest } => {
            // Ours from here on, so that it's closed whatever happens.
            let handed = take_handed(&dest);
            let (reader, name) = in_room(shared, &room_id, |r| {
                let e = r
                    .chat
                    .files
                    .values()
                    .find(|e| e.no == no)
                    .ok_or_else(|| anyhow!("no file #{no}"))?;
                if !matches!(e.state, FileState::Ready) {
                    return Err(anyhow!("file #{no} isn't ready ({})", e.info().state));
                }
                let reader = e.reader().ok_or_else(|| anyhow!("file #{no} has no local copy"))?;
                Ok((reader, e.name.clone()))
            })?;
            if let Some((mut out, name)) = handed {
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
            in_room(shared, &room_id, |r| match r.call_info() {
                Some(c) if c.joined => Err(anyhow!("you're already in the call")),
                Some(_) => r.set_my_presence(true),
                None => r.start_call(),
            })?;
        }
        IpcRequest::Radio { room_id } => {
            let id = room_arg(&room_id)?;
            lock(shared).radio_handover(&id)?;
        }
        IpcRequest::Hangup { room_id } => {
            in_room(shared, &room_id, |r| r.set_my_presence(false))?;
        }
        IpcRequest::VoiceOut { room_id, opus } => {
            let id = room_arg(&room_id)?;
            let opus = Zeroizing::new(hex::decode(opus).map_err(|_| anyhow!("bad voice frame"))?);
            lock(shared).room(&id, |r| r.send_voice(&opus)).transpose()?;
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugSendFileAs { room_id, path, name } => {
            let id = room_arg(&room_id)?;
            let (file, real) = open_to_send(&path)?;
            send_file(shared.clone(), id, file, &real, true, Some(name)).await?;
            ok(tx, "sent");
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugRaw { room_id, hex, times } => {
            let msg = commx_core::wire::decode(&hex::decode(hex)?)?;
            let msg = Arc::new(msg);
            in_room(shared, &room_id, |r| {
                (0..times.unwrap_or(1)).for_each(|_| r.net.send_all(msg.clone()));
                Ok(())
            })?;
            ok(tx, "sent raw");
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugSubmit { room_id, kind, size } => {
            in_room(shared, &room_id, |r| r.debug_submit(&kind, size))?;
            ok(tx, "submitted");
        }
        #[cfg(debug_assertions)]
        IpcRequest::DebugFault { scope, room_id } => {
            let mut d = lock(shared);
            match (scope.as_str(), room_id.as_deref().and_then(parse_room_id)) {
                ("ipc", _) => panic!("injected fault: ipc handler"),
                ("tick-task", _) => d.change(|n| n.tick_fault = true),
                (s @ ("wire" | "tick" | "drop"), Some(id)) => {
                    let s = match s {
                        "wire" => "wire",
                        "tick" => "tick",
                        _ => "drop",
                    };
                    d.in_room(&id, |r| {
                        r.net.fault_armed = Some(s);
                        Ok(())
                    })?;
                }
                _ => return Err(anyhow!("unknown fault scope")),
            }
            ok(tx, "fault armed");
        }
        IpcRequest::Nuke { room_id: None } => {
            lock(shared).change(|n| n.end_all("nuked by you"));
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

    fn daemon() -> (Shared, Arc<Transport>, String) {
        let transport = Arc::new(Transport::tcp("127.0.0.1:1".into()));
        let mut d = crate::state::Daemon::new(std::env::temp_dir(), transport.clone(), false);
        d.add_alias(Identity::generate("me"), true);
        let kill = commx_core::room::KillMode::HostOnly;
        let id = d.create_room("tea", kill, 15, false, &Default::default(), "127.0.0.1:1".into());
        (Arc::new(std::sync::Mutex::new(d)), transport, room_id_hex(&id.unwrap()))
    }

    async fn event(c: &Client) -> IpcEvent {
        let json = tokio::time::timeout(Duration::from_secs(5), c.next()).await.expect("an event");
        serde_json::from_slice(&json).unwrap()
    }

    /// A client that reads slowly still hears things in the order they
    /// happened: a line that's gone doesn't come back with older history.
    #[tokio::test]
    async fn answers_and_events_arrive_in_order() {
        let (shared, transport, room_id) = daemon();
        let id = parse_room_id(&room_id).unwrap();
        let tx = lock(&shared).events.subscribe();
        for n in 1..=50 {
            let mut line = commx_core::ipc::ChatLine::new("me", "here");
            line.id = n;
            lock(&shared).room(&id, |r| r.push(line));
            let req = IpcRequest::History { room_id: room_id.clone() };
            handle(&shared, &transport, req, &tx).await.unwrap();
            let gone = IpcEvent::LineGone { room_id: room_id.clone(), id: n };
            lock(&shared).room(&id, |r| {
                r.chat.lines = Default::default();
                r.ev.send(gone);
            });
            handle(&shared, &transport, IpcRequest::Status, &tx).await.unwrap();
        }
        // By now all of it is waiting. Every round comes out as it went in.
        for n in 1..=50 {
            assert!(matches!(event(&tx).await, IpcEvent::Line { line, .. } if line.id == n));
            let IpcEvent::History { lines, .. } = event(&tx).await else { panic!("history") };
            assert!(lines.iter().any(|l| l.id == n));
            assert!(matches!(event(&tx).await, IpcEvent::LineGone { id, .. } if id == n));
            assert!(matches!(event(&tx).await, IpcEvent::Status { .. }));
        }
    }

    /// One that reads nothing at all is told to start over, and doesn't lose
    /// the answers to what it asked.
    #[tokio::test]
    async fn a_client_that_falls_behind_starts_over() {
        let (shared, transport, room_id) = daemon();
        let (slow, quick) = {
            let d = lock(&shared);
            (d.events.subscribe(), d.events.subscribe())
        };
        handle(&shared, &transport, IpcRequest::Status, &slow).await.unwrap();
        for id in 0..3000 {
            lock(&shared).emit(IpcEvent::LineGone { room_id: room_id.clone(), id });
            assert!(matches!(event(&quick).await, IpcEvent::LineGone { id: i, .. } if i == id));
        }
        assert!(matches!(event(&slow).await, IpcEvent::Status { .. }));
        assert!(matches!(event(&slow).await, IpcEvent::Resync));
        let mut last = 0;
        while last != 2999 {
            let IpcEvent::LineGone { id, .. } = event(&slow).await else { panic!("a line") };
            assert!(last == 0 || id == last + 1);
            last = id;
        }
        // Gone: nothing is kept for it.
        slow.close();
        lock(&shared).emit(IpcEvent::Resync);
        let next = tokio::time::timeout(Duration::from_millis(50), slow.next());
        assert!(next.await.is_err());
    }

    #[tokio::test]
    async fn a_picked_file_is_closed_when_saving_fails() {
        let (shared, transport, _) = daemon();
        let tx = lock(&shared).events.subscribe();
        let dest = crate::hand_over(std::fs::File::open("Cargo.toml").unwrap(), "file.txt");
        let req = IpcRequest::SaveFile { room_id: "00".repeat(16), no: 1, dest: dest.clone() };
        let e = handle(&shared, &transport, req, &tx).await.unwrap_err();
        assert!(e.to_string().contains("no such room"), "{e}");
        assert!(take_handed(&dest).is_none());
    }
}
