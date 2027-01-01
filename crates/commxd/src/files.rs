//! Shared files at rest.
//!
//! A received file lives in `<data-dir>/blobs/<random>.blob` as ciphertext only:
//! fixed-size slots of `nonce | len | ct | random padding`, with the slot count
//! padded up to a size bucket and the spare slots filled with random bytes.
//! The name and the size on disk say little, and the bytes look random. The
//! file key exists only in RAM, so dropping it (a nuke) makes the blob noise,
//! and the blob is unlinked too.
//!
//! Chunks are checked under the daemon lock but written outside it: accepting
//! one hands back a [`StoreJob`] that the connection's own task runs on a
//! blocking thread, so a slow disk only slows the sender down.

use anyhow::{bail, Context, Result};
use commx_core::chain::{chunk_aad, FileMeta, FILE_CHUNK};
use commx_core::crypto::aead_decrypt;
use commx_core::ipc::FileInfo;
use commx_core::secmem::Locked;
use rand::{rngs::OsRng, RngCore};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const SLOT: u64 = (24 + 4 + FILE_CHUNK + 16).next_multiple_of(64) as u64;

/// Pad to the next power of two up to 64 slots (2 MiB), then to multiples of 64.
fn padded_slots(chunks: u32) -> u64 {
    let c = chunks as u64;
    if c <= 64 {
        c.next_power_of_two()
    } else {
        c.next_multiple_of(64)
    }
}

pub fn blob_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("blobs")
}

/// Received files one room may keep on this disk, all together and per sender.
pub const MAX_ROOM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_AUTHOR_BYTES: u64 = 1024 * 1024 * 1024;

/// Take the data folder for this process. A second daemon on the same folder
/// would delete the blobs the first one is using, so it must not start.
/// The lock goes when the returned file is dropped, or the process dies. Also
/// returns whether there is a lock at all.
pub fn lock_data_dir(data_dir: &Path) -> Result<(File, bool)> {
    let path = data_dir.join("commxd.lock");
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    // Whoever can open it can lock it, too.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let f = opts.open(&path).with_context(|| format!("can't open {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => Ok((f, true)),
        Err(std::fs::TryLockError::WouldBlock) => {
            bail!("another commxd is already using {}", data_dir.display())
        }
        Err(std::fs::TryLockError::Error(e)) => {
            // Some filesystems have no locks; better to run than not.
            crate::say(format!("commxd: can't lock {}: {e}", data_dir.display()));
            Ok((f, false))
        }
    }
}

/// Blobs left behind by a crash are undecryptable (their keys died with the
/// process); remove them at startup. Only those: the folder may not be ours
/// alone. Call only while holding the lock.
pub fn purge_orphans(data_dir: &Path) {
    let dir = blob_dir(data_dir);
    let Ok(all) = std::fs::read_dir(&dir) else { return };
    for entry in all.flatten() {
        let name = entry.file_name();
        let ours = name.to_str().and_then(|n| n.strip_suffix(".blob")).is_some_and(|n| {
            n.len() == 32 && n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if ours && entry.file_type().is_ok_and(|t| t.is_file()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    // Only if nothing else is in it.
    let _ = std::fs::remove_dir(&dir);
}

pub struct Blob {
    path: PathBuf,
    file: Arc<File>,
}

#[cfg(unix)]
fn write_at(f: &File, buf: &[u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, at)
}

#[cfg(windows)]
fn write_at(f: &File, mut buf: &[u8], mut at: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        let n = std::os::windows::fs::FileExt::seek_write(f, buf, at)?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        buf = &buf[n..];
        at += n as u64;
    }
    Ok(())
}

/// One accepted chunk on its way to disk.
pub struct StoreJob {
    file: Arc<File>,
    idx: u32,
    nonce: [u8; 24],
    ct: Vec<u8>,
    /// Slots to fill with noise after the last chunk.
    pad: std::ops::Range<u64>,
}

impl StoreJob {
    /// Blocking.
    pub fn run(&self) -> Result<()> {
        let mut slot = vec![0u8; SLOT as usize];
        slot[..24].copy_from_slice(&self.nonce);
        slot[24..28].copy_from_slice(&(self.ct.len() as u32).to_le_bytes());
        slot[28..28 + self.ct.len()].copy_from_slice(&self.ct);
        OsRng.fill_bytes(&mut slot[28 + self.ct.len()..]);
        write_at(&self.file, &slot, self.idx as u64 * SLOT)?;
        for i in self.pad.clone() {
            OsRng.fill_bytes(&mut slot);
            write_at(&self.file, &slot, i * SLOT)?;
        }
        Ok(())
    }
}

impl Blob {
    fn create(data_dir: &Path) -> Result<Self> {
        let dir = blob_dir(data_dir);
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let mut name = [0u8; 16];
        OsRng.fill_bytes(&mut name);
        let path = dir.join(format!("{}.blob", hex::encode(name)));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let file = opts.open(&path)?;
        Ok(Self { path, file: Arc::new(file) })
    }
}

impl Drop for Blob {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

pub enum FileState {
    /// Chunks handed to the network so far.
    Sending(u32),
    Sent,
    /// Chunks safely on disk so far.
    Receiving(u32),
    Verifying,
    Ready,
    Failed(String),
}

pub struct FileEntry {
    pub no: u32,
    pub id: [u8; 16],
    pub author: [u8; 32],
    pub from: String,
    pub name: String,
    pub size: u64,
    pub chunks: u32,
    pub hash: [u8; 32],
    pub key: Locked<32>,
    pub blob: Option<Blob>,
    pub state: FileState,
    pub last_progress: std::time::Instant,
    /// Chunks that arrived and checked out, whether or not we keep the file:
    /// the host relays each one exactly once.
    got: Vec<bool>,
    accepted: u32,
    /// The author sent something no honest client would.
    bad: bool,
    /// Host: members too slow to keep receiving this file.
    pub skip: HashSet<[u8; 32]>,
}

/// What to do with a chunk that arrived.
pub enum Chunk {
    /// Garbage, a repeat, or after the end: ignore, and don't relay.
    Rejected,
    /// Good. Relay it, and store it if there's a job (we may have declined
    /// the file ourselves).
    Accepted(Option<StoreJob>),
}

impl FileEntry {
    pub fn incoming(
        no: u32,
        id: [u8; 16],
        author: [u8; 32],
        from: String,
        meta: &FileMeta,
        data_dir: &Path,
        // Bytes this room (and this sender) may still store.
        quota: u64,
    ) -> Self {
        let (blob, state) = if meta.size > quota {
            (None, FileState::Failed("over this room's file limit".into()))
        } else {
            match Blob::create(data_dir) {
                Ok(b) => (Some(b), FileState::Receiving(0)),
                Err(e) => (None, FileState::Failed(format!("can't store: {e}"))),
            }
        };
        Self::new(no, id, author, from, meta, blob, state)
    }

    pub fn outgoing(
        no: u32,
        id: [u8; 16],
        author: [u8; 32],
        from: String,
        meta: &FileMeta,
    ) -> Self {
        Self::new(no, id, author, from, meta, None, FileState::Sending(0))
    }

    fn new(
        no: u32,
        id: [u8; 16],
        author: [u8; 32],
        from: String,
        meta: &FileMeta,
        blob: Option<Blob>,
        state: FileState,
    ) -> Self {
        Self {
            no,
            id,
            author,
            from,
            name: meta.name.clone(),
            size: meta.size,
            chunks: meta.chunks,
            hash: meta.hash,
            key: Locked::from_bytes(&meta.key),
            blob,
            state,
            last_progress: std::time::Instant::now(),
            got: vec![false; meta.chunks as usize],
            accepted: 0,
            bad: false,
            skip: HashSet::new(),
        }
    }

    /// Disk space this file takes or will take.
    pub fn held(&self) -> u64 {
        self.blob.as_ref().map_or(0, |_| self.size)
    }

    /// Give up on this file and drop what's here of it.
    pub fn fail(&mut self, why: impl Into<String>) {
        self.state = FileState::Failed(why.into());
        self.blob = None;
    }

    fn percent(&self, n: u32) -> u64 {
        n as u64 * 100 / self.chunks.max(1) as u64
    }

    /// Nothing happened for a while: the sender left, a relay skipped chunks
    /// for us, or we had given up before the host announced our file.
    pub fn stalled(&self, after: std::time::Duration) -> bool {
        matches!(self.state, FileState::Receiving(_) | FileState::Sending(_))
            && self.last_progress.elapsed() > after
    }

    /// The check of everything that arrived is done. Nothing if it was
    /// cancelled meanwhile.
    pub fn verified(&mut self, res: Result<()>) -> Option<Result<()>> {
        if !matches!(self.state, FileState::Verifying) {
            return None;
        }
        match &res {
            Ok(()) => self.state = FileState::Ready,
            Err(e) => self.fail(e.to_string()),
        }
        Some(res)
    }

    /// We sent all of it, or couldn't. False if it was cancelled meanwhile.
    pub fn finish_sending(&mut self, res: &Result<()>) -> bool {
        if !matches!(self.state, FileState::Sending(_)) {
            return false;
        }
        match res {
            Ok(()) => self.state = FileState::Sent,
            Err(e) => self.fail(format!("{e:#}")),
        }
        true
    }

    pub fn info(&self) -> FileInfo {
        let state = match &self.state {
            FileState::Sending(n) => format!("sending {}%", self.percent(*n)),
            FileState::Sent => "sent".into(),
            FileState::Receiving(n) => format!("receiving {}%", self.percent(*n)),
            FileState::Verifying => "verifying".into(),
            FileState::Ready => "ready".into(),
            FileState::Failed(e) => format!("failed: {e}"),
        };
        FileInfo {
            no: self.no,
            name: self.name.clone(),
            size: self.size,
            from: self.from.clone(),
            state,
        }
    }

    /// Check a chunk that arrived. Cheap and in memory; the disk write is the
    /// returned job.
    pub fn accept_chunk(&mut self, idx: u32, nonce: &[u8; 24], ct: &[u8]) -> Chunk {
        if self.bad || self.got.get(idx as usize).is_none_or(|got| *got) {
            return Chunk::Rejected;
        }
        // Authenticate now so garbage is caught early; plaintext is dropped (wiped).
        let Ok(plain) = aead_decrypt(self.key.bytes(), nonce, ct, &chunk_aad(&self.id, idx)) else {
            self.bad = true;
            self.fail("corrupt chunk");
            return Chunk::Rejected;
        };
        // Exact size: a bigger chunk would overflow its slot on disk, a
        // smaller one would fail verify() after the whole transfer.
        let start = idx as usize * FILE_CHUNK;
        let want = (self.size as usize - start).min(FILE_CHUNK);
        if plain.len() != want {
            self.bad = true;
            self.fail("wrong chunk size");
            return Chunk::Rejected;
        }
        self.got[idx as usize] = true;
        self.accepted += 1;
        self.last_progress = std::time::Instant::now();
        let last = self.accepted == self.chunks;
        let job = match (&self.state, &self.blob) {
            (FileState::Receiving(_), Some(blob)) => Some(StoreJob {
                file: blob.file.clone(),
                idx,
                nonce: *nonce,
                ct: ct.to_vec(),
                pad: if last { self.chunks as u64..padded_slots(self.chunks) } else { 0..0 },
            }),
            _ => None,
        };
        Chunk::Accepted(job)
    }

    /// A [`StoreJob`] finished. Returns a reader to verify the file with once
    /// everything is on disk.
    pub fn chunk_stored(&mut self, res: Result<()>) -> Option<BlobReader> {
        let FileState::Receiving(n) = &mut self.state else { return None };
        if let Err(e) = res {
            self.fail(format!("disk: {e}"));
            return None;
        }
        *n += 1;
        if *n < self.chunks {
            return None;
        }
        self.state = FileState::Verifying;
        self.reader()
    }

    /// What a blocking task needs to verify or export this file.
    pub fn reader(&self) -> Option<BlobReader> {
        let blob = self.blob.as_ref()?;
        Some(BlobReader {
            path: blob.path.clone(),
            id: self.id,
            chunks: self.chunks,
            size: self.size,
            hash: self.hash,
            key: self.key.clone(),
        })
    }
}

pub struct BlobReader {
    path: PathBuf,
    id: [u8; 16],
    chunks: u32,
    size: u64,
    hash: [u8; 32],
    key: Locked<32>,
}

impl BlobReader {
    /// Decrypt every chunk in order, feeding plaintext to `sink`.
    fn stream(&self, mut sink: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let mut f = File::open(&self.path)?;
        let mut slot = zeroize::Zeroizing::new(vec![0u8; SLOT as usize]);
        let mut total = 0u64;
        for idx in 0..self.chunks {
            f.seek(SeekFrom::Start(idx as u64 * SLOT))?;
            f.read_exact(&mut slot)?;
            let nonce: [u8; 24] = slot[..24].try_into().unwrap();
            let len = u32::from_le_bytes(slot[24..28].try_into().unwrap()) as usize;
            if len > SLOT as usize - 28 {
                bail!("corrupt blob");
            }
            let plain = aead_decrypt(
                self.key.bytes(),
                &nonce,
                &slot[28..28 + len],
                &chunk_aad(&self.id, idx),
            )?;
            total += plain.len() as u64;
            sink(&plain)?;
        }
        if total != self.size {
            bail!("size mismatch");
        }
        Ok(())
    }

    /// Check the reassembled plaintext against the signed announcement.
    pub fn verify(&self) -> Result<()> {
        let mut h = blake3::Hasher::new();
        self.stream(|p| {
            h.update(p);
            Ok(())
        })?;
        if h.finalize().as_bytes() != &self.hash {
            bail!("hash mismatch");
        }
        Ok(())
    }

    /// Write the checked, decrypted contents to an open file.
    pub fn write_to(&self, out: &mut File) -> Result<()> {
        self.verify()?;
        self.stream(|p| Ok(out.write_all(p)?))
    }

    /// Write a decrypted copy to `dest`, refusing to overwrite anything.
    pub fn export(&self, dest: &Path) -> Result<()> {
        self.verify()?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        // Never follow a symlink someone planted at the destination name, and
        // don't let other users read what was a private file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        let mut out =
            opts.open(dest).with_context(|| format!("can't create {}", dest.display()))?;
        let res = self.stream(|p| Ok(out.write_all(p)?));
        if res.is_err() {
            let _ = std::fs::remove_file(dest);
        } else {
            mark_downloaded(&out, dest);
        }
        res
    }
}

/// Files the app around this daemon opened for it. An Android app gets open
/// files from the system's picker, not paths. Keyed by a random name that
/// stands in for the path in `SendFile` and `SaveFile`, and usable once.
static HANDED: Mutex<Vec<(String, File, String)>> = Mutex::new(Vec::new());

/// Give the daemon an open file called `name`; returns what to say as its path.
pub fn hand_over(file: File, name: &str) -> String {
    let mut id = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id);
    let token = format!("handed:{}", hex::encode(id));
    let mut all = HANDED.lock().unwrap_or_else(|e| e.into_inner());
    all.push((token.clone(), file, name.to_string()));
    token
}

/// Take back a file given to [`hand_over`].
pub fn take_handed(token: &str) -> Option<(File, String)> {
    let mut all = HANDED.lock().unwrap_or_else(|e| e.into_inner());
    let i = all.iter().position(|(t, ..)| t == token)?;
    let (_, file, name) = all.swap_remove(i);
    Some((file, name))
}

/// Tell the OS this file came from someone else, so it asks before running it
/// (macOS quarantine, Windows Mark of the Web). Best effort; says nothing
/// about who or where from.
#[allow(unused_variables)]
fn mark_downloaded(f: &File, dest: &Path) {
    #[cfg(target_os = "macos")]
    unsafe {
        use std::os::fd::AsRawFd;
        let value = b"0081;00000000;commx;";
        libc::fsetxattr(
            f.as_raw_fd(),
            c"com.apple.quarantine".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        );
    }
    #[cfg(windows)]
    {
        let mut stream = dest.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
}

/// Hash a file and count its size (first pass before announcing).
pub fn hash_file(f: &mut File) -> Result<(u64, [u8; 32])> {
    let mut h = blake3::Hasher::new();
    let mut buf = zeroize::Zeroizing::new(vec![0u8; FILE_CHUNK]);
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        h.update(&buf[..n]);
    }
    Ok((size, *h.finalize().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commx_core::crypto::aead_encrypt;

    #[test]
    fn padding_buckets() {
        assert_eq!(padded_slots(1), 1);
        assert_eq!(padded_slots(3), 4);
        assert_eq!(padded_slots(64), 64);
        assert_eq!(padded_slots(65), 128);
        assert_eq!(padded_slots(130), 192);
    }

    #[test]
    fn store_verify_export_roundtrip() {
        let dir = std::env::temp_dir().join(format!("cx-files-{}", std::process::id()));
        let data: Vec<u8> = (0..(FILE_CHUNK * 2 + 100)).map(|i| (i % 251) as u8).collect();
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let meta = FileMeta {
            name: "x.bin".into(),
            size: data.len() as u64,
            chunks: FileMeta::expected_chunks(data.len() as u64),
            hash: *blake3::hash(&data).as_bytes(),
            key,
        };
        let id = [3u8; 16];
        let mut e = FileEntry::incoming(1, id, [0; 32], "bob".into(), &meta, &dir, u64::MAX);
        let mut done = None;
        for (i, chunk) in data.chunks(FILE_CHUNK).enumerate().rev() {
            let (n, ct) = aead_encrypt(&key, chunk, &chunk_aad(&id, i as u32)).unwrap();
            let Chunk::Accepted(Some(job)) = e.accept_chunk(i as u32, &n, &ct) else { panic!() };
            assert!(matches!(e.accept_chunk(i as u32, &n, &ct), Chunk::Rejected), "repeat");
            done = e.chunk_stored(job.run());
        }
        assert!(done.is_some());
        let blob_path = e.blob.as_ref().unwrap().path.clone();
        let on_disk = std::fs::read(&blob_path).unwrap();
        assert_eq!(on_disk.len() as u64, 4 * SLOT, "padded to bucket");
        assert!(
            !on_disk.windows(64).any(|w| data.windows(64).next() == Some(w)),
            "no plaintext on disk"
        );

        let r = e.reader().unwrap();
        r.verify().unwrap();
        let out = dir.join("out.bin");
        let _ = std::fs::remove_file(&out);
        r.export(&out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
        assert!(r.export(&out).is_err(), "never overwrites");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        drop(e);
        assert!(!blob_path.exists(), "blob unlinked on drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_chunk_fails_instead_of_panicking() {
        // own dir name: tests run in parallel, don't share the roundtrip test's dir
        let dir = std::env::temp_dir().join(format!("cx-files-big-{}", std::process::id()));
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let size = (FILE_CHUNK * 2) as u64;
        let meta = FileMeta {
            name: "x.bin".into(),
            size,
            chunks: FileMeta::expected_chunks(size),
            hash: [0; 32],
            key,
        };
        let id = [4u8; 16];
        let mut e = FileEntry::incoming(1, id, [0; 32], "mallory".into(), &meta, &dir, u64::MAX);

        // validly encrypted (author has the key), but bigger than a chunk
        let big = vec![7u8; FILE_CHUNK + 1000];
        let (n, ct) = aead_encrypt(&key, &big, &chunk_aad(&id, 0)).unwrap();

        assert!(matches!(e.accept_chunk(0, &n, &ct), Chunk::Rejected));
        assert!(matches!(e.state, FileState::Failed(_)));
        // Nothing after that is relayed either.
        let (n, ct) = aead_encrypt(&key, &big[..FILE_CHUNK], &chunk_aad(&id, 1)).unwrap();
        assert!(matches!(e.accept_chunk(1, &n, &ct), Chunk::Rejected));

        // Over the limit: not stored here, but still relayed to the others.
        let mut e = FileEntry::incoming(1, id, [0; 32], "bob".into(), &meta, &dir, 10);
        assert!(matches!(e.state, FileState::Failed(_)));
        assert!(matches!(e.accept_chunk(1, &n, &ct), Chunk::Accepted(None)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_cancelled_file_stays_cancelled() {
        let meta = FileMeta { name: "x".into(), size: 5, chunks: 1, hash: [0; 32], key: [1; 32] };
        let mut out = FileEntry::outgoing(1, [1; 16], [0; 32], "me".into(), &meta);
        out.fail("cancelled");
        assert!(!out.finish_sending(&Ok(())) && out.info().state == "failed: cancelled");

        let dir = std::env::temp_dir().join(format!("cx-files-cancel-{}", std::process::id()));
        let mut e = FileEntry::incoming(1, [1; 16], [0; 32], "bob".into(), &meta, &dir, u64::MAX);
        let (n, ct) = aead_encrypt(&[1; 32], b"hello", &chunk_aad(&[1; 16], 0)).unwrap();
        let Chunk::Accepted(Some(job)) = e.accept_chunk(0, &n, &ct) else { panic!() };
        assert!(e.chunk_stored(job.run()).is_some(), "being checked now");
        e.fail("cancelled");
        assert!(e.verified(Ok(())).is_none() && e.info().state == "failed: cancelled");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_our_own_leftovers_are_removed() {
        let dir = std::env::temp_dir().join(format!("cx-files-purge-{}", std::process::id()));
        let blobs = blob_dir(&dir);
        drop(Blob::create(&dir).unwrap());
        let ours = blobs.join(format!("{}.blob", "0a".repeat(16)));
        let others = ["notes.txt", "my.blob", "Photos/0a.blob"].map(|n| blobs.join(n));
        std::fs::create_dir_all(blobs.join("Photos")).unwrap();
        for f in others.iter().chain([&ours]) {
            std::fs::write(f, b"x").unwrap();
        }
        purge_orphans(&dir);
        assert!(!ours.exists() && others.iter().all(|f| f.exists()));
        std::fs::remove_dir_all(&blobs).unwrap();
        drop(Blob::create(&dir).unwrap());
        std::fs::write(&ours, b"x").unwrap();
        purge_orphans(&dir);
        assert!(!blobs.exists(), "gone when nothing is left in it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn one_daemon_per_data_folder() {
        let dir = std::env::temp_dir().join(format!("cx-files-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = lock_data_dir(&dir).unwrap();
        assert!(first.1);
        assert!(lock_data_dir(&dir).is_err());
        drop(first);
        lock_data_dir(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
