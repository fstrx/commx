//! Files on the move: announcing and sending them, relaying their chunks (as
//! the host), and taking them in. What's on disk is `files.rs`.

use anyhow::{anyhow, bail, Context, Result};
use commx_core::chain::{
    chunk_aad, file_meta_aad, Body, FileMeta, Payload, FILE_CHUNK, MAX_FILE_SIZE,
};
use commx_core::crypto::aead_encrypt;
use commx_core::ipc::FileInfo;
use commx_core::pending::Kind;
use commx_core::secmem::Locked;
use commx_core::text::safe_file_name;
use commx_core::wire::WireMsg;
use commx_core::{photo, RoomId};
use cxn::engine::{relay, Outgoing, PeerKind, Targets};
use rand::{rngs::OsRng, RngCore};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

use crate::files::{
    hash_file, BlobReader, Chunk, FileEntry, FileState, StoreJob, MAX_AUTHOR_BYTES, MAX_ROOM_BYTES,
};
use crate::state::{human_size, lock, Room, Shared};

const FILE_STALL: Duration = Duration::from_secs(90);
/// Longest a relay waits on slow receivers before giving up on them for this
/// file, so the sender isn't starved into a heartbeat timeout.
const RELAY_WAIT: Duration = Duration::from_secs(5);

/// A chunk that arrived and checked out, and what's still to be done with it
/// once the lock is released.
pub struct Incoming {
    file_id: [u8; 16],
    /// On its way to our own disk.
    store: Option<StoreJob>,
    /// Host: to pass on to these members, awaited (backpressure).
    relay: Option<(Targets, Outgoing)>,
}

impl Incoming {
    pub async fn run(self, shared: &Shared, id: RoomId, from: PeerKind) {
        let fid = self.file_id;
        if let Some(job) = self.store {
            let res = tokio::task::spawn_blocking(move || job.run()).await;
            let res = res.map_err(anyhow::Error::from).and_then(|r| r);
            let reader = lock(shared).room(&id, |r| r.chunk_stored(fid, res)).flatten();
            if let Some(reader) = reader {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let res = tokio::task::spawn_blocking(move || reader.verify()).await;
                    let res = res.map_err(anyhow::Error::from).and_then(|r| r);
                    lock(&shared).room(&id, |r| r.file_verified(fid, res));
                });
            }
        }
        if let Some((targets, msg)) = self.relay {
            let slow = relay(targets, msg, RELAY_WAIT).await;
            lock(shared).room(&id, |r| {
                // We were the slow part, not them.
                r.net.touch(from);
                slow.into_iter().for_each(|pk| r.skip_file(fid, pk));
            });
        }
    }
}

impl Room<'_> {
    /// Bytes `author` may still store here.
    fn file_quota(&self, author: &[u8; 32]) -> u64 {
        let held = |f: &mut dyn Iterator<Item = &FileEntry>| f.map(FileEntry::held).sum::<u64>();
        let room = held(&mut self.chat.files.values());
        let theirs = held(&mut self.chat.files.values().filter(|f| f.author == *author));
        MAX_ROOM_BYTES.saturating_sub(room).min(MAX_AUTHOR_BYTES.saturating_sub(theirs))
    }

    pub fn open_file_meta(
        &self,
        p: &Payload,
        file_id: &[u8; 16],
        nonce: &[u8; 24],
        ct: &[u8],
    ) -> Result<FileMeta> {
        let aad = file_meta_aad(&p.room_id, p.epoch, &p.author, file_id);
        let plain = self.net.decrypt(p.epoch, nonce, ct, &aad)?;
        let mut meta: FileMeta = postcard::from_bytes(&plain)?;
        if !meta.is_consistent() {
            bail!("bad file metadata");
        }
        // Trust boundary: the name is chosen by a peer and later joined onto
        // a local directory by /save. One safe component, nothing else.
        meta.name = safe_file_name(&meta.name);
        Ok(meta)
    }

    /// A `Body::File` block: someone announced a file.
    pub fn apply_file(
        &mut self,
        author: [u8; 32],
        from: String,
        mine: bool,
        file_id: [u8; 16],
        meta: &FileMeta,
    ) -> Result<()> {
        if self.chat.files.contains_key(&file_id) {
            bail!("duplicate file id");
        }
        self.chat.next_file_no = self.chat.next_file_no.saturating_add(1);
        let no = self.chat.next_file_no;
        let entry = if mine {
            FileEntry::outgoing(no, file_id, author, from.clone(), meta)
        } else {
            let quota = self.file_quota(&author);
            FileEntry::incoming(no, file_id, author, from.clone(), meta, self.data_dir, quota)
        };
        let note = match &entry.state {
            FileState::Failed(why) => format!(" — not receiving it: {why}"),
            _ => String::new(),
        };
        let size = human_size(meta.size);
        let name = entry.name.clone();
        self.chat.files.insert(file_id, entry);
        self.system(format!("📎 {from} is sharing #{no} '{name}' ({size}){note}"));
        Ok(())
    }

    /// Announce a file through the chain. Returns where its chunks must go,
    /// and for a member the signature to watch for: the file only exists once
    /// the host's block brings it back.
    fn announce_file(
        &mut self,
        file_id: [u8; 16],
        meta: &FileMeta,
    ) -> Result<(Targets, Option<Vec<u8>>)> {
        if self.chat.radio.is_some() {
            bail!("radio rooms carry text only");
        }
        self.net.can_write()?;
        let plain = Zeroizing::new(postcard::to_allocvec(meta)?);
        let aad = file_meta_aad(&self.net.id(), self.net.epoch(), &self.net.my_pk(), &file_id);
        let (nonce, ct) = self.net.encrypt(&plain, &aad)?;
        let targets = self.net.bulk_lanes();
        let sig = self.net.post(Kind::File, Body::File { file_id, nonce, ct })?;
        Ok((targets, sig))
    }

    /// A file chunk arrived on one of this room's connections.
    pub fn on_chunk(&mut self, kind: PeerKind, msg: WireMsg) -> Option<Incoming> {
        let WireMsg::FileChunk { file_id, idx, nonce, ct, .. } = &msg else { return None };
        let file_id = *file_id;
        let me = self.net.my_pk();
        let entry = self.chat.files.get_mut(&file_id)?;
        // Only the announcer may supply chunks; the host only relays.
        let allowed = match kind {
            PeerKind::Member(pk) => entry.author == pk,
            PeerKind::Host => entry.author != me,
        };
        if !allowed {
            return None;
        }
        let was_ok = !matches!(entry.state, FileState::Failed(_));
        let store = match entry.accept_chunk(*idx, nonce, ct) {
            Chunk::Accepted(job) => job,
            // Not relayed either: a member can't use us to multiply junk.
            Chunk::Rejected => {
                if let (true, FileState::Failed(why)) = (was_ok, &entry.state) {
                    let line = format!("📎 #{} '{}' failed: {why}", entry.no, entry.name);
                    self.system(line);
                }
                return None;
            }
        };
        let relay = match kind {
            PeerKind::Member(author) => {
                let mut targets = self.net.bulk_lanes();
                targets.retain(|(pk, _)| *pk != author && !entry.skip.contains(pk));
                Some((targets, Arc::new(msg)))
            }
            PeerKind::Host => None,
        };
        Some(Incoming { file_id, store, relay })
    }

    /// Host: this member can't keep up with a file; stop sending it to them so
    /// the sender and everyone else aren't held up.
    fn skip_file(&mut self, file_id: [u8; 16], pk: [u8; 32]) {
        let name = self.who_is(&pk);
        let Some(f) = self.chat.files.get_mut(&file_id) else { return };
        if f.skip.insert(pk) {
            let line = format!("📎 {name} is too slow for #{}; they won't get it", f.no);
            self.system(line);
        }
    }

    /// A chunk reached the disk (or didn't).
    fn chunk_stored(&mut self, file_id: [u8; 16], res: Result<()>) -> Option<BlobReader> {
        let f = self.chat.files.get_mut(&file_id)?;
        let reader = f.chunk_stored(res);
        if let (None, FileState::Failed(why)) = (&reader, &f.state) {
            let line = format!("📎 #{} '{}' failed: {why}", f.no, f.name);
            self.system(line);
        }
        reader
    }

    /// Background hash check of a received file finished.
    fn file_verified(&mut self, file_id: [u8; 16], res: Result<()>) {
        let Some(e) = self.chat.files.get_mut(&file_id) else { return };
        let (no, name) = (e.no, e.name.clone());
        let line = match res {
            Ok(()) => {
                e.state = FileState::Ready;
                format!("📎 #{no} '{name}' ready — /save {no} [path]")
            }
            Err(err) => {
                e.fail(err.to_string());
                format!("📎 #{no} '{name}' failed verification: {err}")
            }
        };
        self.system(line);
    }

    pub fn cancel_file(&mut self, no: u32) -> Result<()> {
        let f = self
            .chat
            .files
            .values_mut()
            .find(|f| f.no == no)
            .ok_or_else(|| anyhow!("no file #{no}"))?;
        if matches!(f.state, FileState::Sent | FileState::Failed(_)) {
            bail!("file #{no} is already {}", f.info().state);
        }
        f.fail("cancelled");
        let line = format!("📎 #{no} '{}' cancelled", f.name);
        self.system(line);
        Ok(())
    }

    /// Give up on files that stopped arriving.
    pub fn fail_stalled_files(&mut self) {
        let mut lines = Vec::new();
        for f in self.chat.files.values_mut().filter(|f| f.stalled(FILE_STALL)) {
            f.fail("transfer stalled");
            lines.push(format!("📎 #{} '{}' failed: transfer stalled", f.no, f.name));
        }
        lines.into_iter().for_each(|l| self.system(l));
    }

    pub fn file_list(&self) -> Vec<FileInfo> {
        let mut v: Vec<FileInfo> = self.chat.files.values().map(FileEntry::info).collect();
        v.sort_by_key(|f| f.no);
        v
    }
}

/// Longest the sender itself waits on a receiver that takes nothing.
const SEND_WAIT: Duration = Duration::from_secs(60);

/// Where the bytes of an outgoing file come from.
struct Source {
    size: u64,
    hash: [u8; 32],
    data: Box<dyn AsyncRead + Send + Unpin>,
    /// Something to tell the sender about the file's hidden contents.
    note: Option<String>,
}

/// Open a file to send. Photos lose their metadata (place, camera, time).
fn open_source(mut file: std::fs::File, name: &str) -> Result<Source> {
    use std::io::{Read, Seek};
    let len = file.metadata()?.len();
    if len > MAX_FILE_SIZE {
        bail!("file too large (max {})", human_size(MAX_FILE_SIZE));
    }
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e).to_ascii_lowercase();
    let photo = ["jpg", "jpeg", "jpe", "jfif", "png", "webp"].contains(&ext.as_str());
    let warn = || {
        Some(format!(
            "⚠ '{name}' may say where and when it was made; commx can't remove that from this file"
        ))
    };
    if photo && len <= photo::MAX_PHOTO {
        let mut raw = Zeroizing::new(Vec::with_capacity(len as usize + 1));
        (&file).take(photo::MAX_PHOTO).read_to_end(&mut raw)?;
        file.rewind()?;
        if let Some(clean) = photo::strip(&raw) {
            let note = (clean.len() < raw.len())
                .then(|| format!("removed hidden photo data (place, camera, time) from '{name}'"));
            return Ok(Source {
                size: clean.len() as u64,
                hash: *blake3::hash(&clean).as_bytes(),
                data: Box::new(std::io::Cursor::new(Wiped(clean))),
                note,
            });
        }
    }
    let (size, hash) = hash_file(&mut file)?;
    file.rewind().context("this file can't be read twice")?;
    let f = tokio::fs::File::from_std(file);
    let note = if photo || photo::may_keep_metadata(name) { warn() } else { None };
    Ok(Source { size, hash, data: Box::new(f), note })
}

/// `Zeroizing<Vec<u8>>` as something a `Cursor` can read.
struct Wiped(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Wiped {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Share a file: hash it, announce it through the chain, then stream
/// encrypted chunks on the bulk lane.
///
/// `raw_name` (debug builds only, for tests) announces the file under an
/// unsanitized name, impersonating a malicious sender.
pub async fn send_file(
    shared: Shared,
    id: RoomId,
    file: std::fs::File,
    name: &str,
    raw_name: Option<String>,
) -> Result<()> {
    let mut name = safe_file_name(name);
    let n = name.clone();
    let src = tokio::task::spawn_blocking(move || open_source(file, &n)).await??;
    let Source { size, hash, mut data, note } = src;
    if let (true, Some(raw)) = (cfg!(debug_assertions), raw_name) {
        name = raw;
    }
    let key = Locked::<32>::random();
    let meta =
        FileMeta { name, size, chunks: FileMeta::expected_chunks(size), hash, key: *key.bytes() };
    let mut file_id = [0u8; 16];
    OsRng.fill_bytes(&mut file_id);

    let (mut targets, sig) = lock(&shared).in_room(&id, |r| {
        if let Some(n) = note {
            r.system(n);
        }
        r.announce_file(file_id, &meta)
    })?;
    let gone = || anyhow!("the room is gone");
    // Until the announcement comes back in a block, nobody knows this file
    // and its chunks would be thrown away.
    if let Some(sig) = &sig {
        loop {
            let (known, waiting) = lock(&shared)
                .room(&id, |r| (r.chat.files.contains_key(&file_id), r.net.is_pending(sig)))
                .ok_or_else(gone)?;
            if known {
                break;
            }
            if !waiting {
                bail!("the host didn't take the file");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let mut buf = Zeroizing::new(vec![0u8; FILE_CHUNK]);
    let mut sent = 0u64;
    for idx in 0..meta.chunks {
        let cancelled = lock(&shared)
            .room(&id, |r| {
                let f =
                    r.chat.files.get_mut(&file_id).ok_or_else(|| anyhow!("the file is gone"))?;
                if matches!(f.state, FileState::Failed(_)) {
                    return Ok::<_, anyhow::Error>(true);
                }
                f.state = FileState::Sending(idx);
                Ok(false)
            })
            .ok_or_else(gone)??;
        if cancelled {
            return Ok(());
        }
        let mut n = 0;
        while n < FILE_CHUNK {
            let r = data.read(&mut buf[n..]).await?;
            if r == 0 {
                break;
            }
            n += r;
        }
        sent += n as u64;
        let (nonce, ct) = aead_encrypt(key.bytes(), &buf[..n], &chunk_aad(&file_id, idx))?;
        let msg = Arc::new(WireMsg::FileChunk { room_id: id, file_id, idx, nonce, ct });
        let slow = relay(targets.clone(), msg, SEND_WAIT).await;
        targets.retain(|(pk, tx)| !slow.contains(pk) && !tx.is_closed());
        let nobody_left = targets.is_empty();
        let go_on = lock(&shared)
            .room(&id, |r| {
                if r.net.is_host() {
                    slow.into_iter().for_each(|pk| r.skip_file(file_id, pk));
                    return true;
                }
                if nobody_left {
                    if let Some(f) = r.chat.files.get_mut(&file_id) {
                        f.fail("connection lost");
                        let line = format!("📎 #{} failed: connection lost", f.no);
                        r.system(line);
                    }
                }
                !nobody_left
            })
            .ok_or_else(gone)?;
        if !go_on {
            return Ok(());
        }
    }

    lock(&shared).room(&id, |r| {
        let Some(e) = r.chat.files.get_mut(&file_id) else { return };
        let line = if sent != size {
            e.fail("file changed while sending");
            format!("📎 #{} failed: file changed while sending", e.no)
        } else {
            e.state = FileState::Sent;
            format!("📎 #{} sent", e.no)
        };
        r.system(line);
    });
    Ok(())
}
