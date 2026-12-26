//! Memory hygiene: make a RAM dump / memory scan of commx useless for
//! recovering messages or keys.
//!
//! - [`ZeroizingAlloc`]: global allocator that wipes every block on free, so
//!   plaintext never lingers in freed heap memory.
//! - [`Locked`]: page-aligned, page-locked (no swap), dump-excluded, wiped-on-drop
//!   storage for keys.
//! - [`SealedLog`]: message history kept encrypted in RAM under a locked key and
//!   decrypted only for the moment it's needed.
//! - [`ZLines`]: line reader whose buffers are wiped, replacing `BufReader`.
//! - [`harden_process`]: no core dumps, no debugger attach where the OS allows.
//!
//! Limits: live plaintext exists while it's being shown or sent, and anything
//! with root/kernel access can read the locked keys. This raises the bar from
//! "grep the dump" to "reverse the process while it runs".

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::ptr::NonNull;
use std::sync::atomic::{compiler_fence, AtomicBool, Ordering};

use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{aead_decrypt, aead_encrypt};

/// Overwrite `len` bytes at `ptr` with zeros in a way the optimizer can't drop.
///
/// # Safety
/// `ptr..ptr+len` must be valid for writes.
unsafe fn wipe(ptr: *mut u8, len: usize) {
    const WORD: usize = std::mem::size_of::<usize>();
    let mut i = 0;
    // A block of bytes can start anywhere, but a word must be aligned.
    while i < len && !(ptr as usize + i).is_multiple_of(WORD) {
        std::ptr::write_volatile(ptr.add(i), 0);
        i += 1;
    }
    while len - i >= WORD {
        std::ptr::write_volatile(ptr.add(i) as *mut usize, 0);
        i += WORD;
    }
    while i < len {
        std::ptr::write_volatile(ptr.add(i), 0);
        i += 1;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipes every heap block before returning it to the system allocator.
/// `realloc` uses the trait's default (alloc + copy + dealloc), so the old
/// block of a growing `Vec`/`String` is wiped too.
pub struct ZeroizingAlloc;

unsafe impl GlobalAlloc for ZeroizingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        wipe(ptr, layout.size());
        System.dealloc(ptr, layout)
    }
}

fn page_size() -> usize {
    #[cfg(unix)]
    {
        (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).max(4096) as usize
    }
    #[cfg(windows)]
    {
        let mut info: windows_sys::Win32::System::SystemInformation::SYSTEM_INFO =
            unsafe { std::mem::zeroed() };
        unsafe { windows_sys::Win32::System::SystemInformation::GetSystemInfo(&mut info) };
        (info.dwPageSize as usize).max(4096)
    }
    // WebAssembly: no paging or locking; keep allocations small.
    #[cfg(not(any(unix, windows)))]
    {
        64
    }
}

/// Set once some key couldn't be pinned in RAM.
static LOCK_FAILED: AtomicBool = AtomicBool::new(false);

/// Has any key page failed to lock so far? It works anyway, but the OS may
/// write that key to swap, so the user should hear about it.
pub fn memory_lock_failed() -> bool {
    LOCK_FAILED.load(Ordering::Relaxed)
}

/// Pin pages in RAM and keep them out of core dumps. Best effort: failure
/// (e.g. RLIMIT_MEMLOCK) leaves the data wiped-on-drop but swappable, and is
/// remembered for [`memory_lock_failed`].
#[cfg_attr(any(miri, not(any(unix, windows))), allow(unused_variables))]
fn lock_pages(ptr: *mut u8, len: usize) {
    // Miri has no mlock.
    #[cfg(all(unix, not(miri)))]
    unsafe {
        if libc::mlock(ptr as *const libc::c_void, len) != 0 {
            LOCK_FAILED.store(true, Ordering::Relaxed);
        }
        #[cfg(target_os = "linux")]
        libc::madvise(ptr as *mut libc::c_void, len, libc::MADV_DONTDUMP);
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Memory::VirtualLock;
        if VirtualLock(ptr as *const core::ffi::c_void, len) == 0 {
            LOCK_FAILED.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg_attr(any(miri, not(any(unix, windows))), allow(unused_variables))]
fn unlock_pages(ptr: *mut u8, len: usize) {
    #[cfg(all(unix, not(miri)))]
    unsafe {
        libc::munlock(ptr as *const libc::c_void, len);
    }
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(ptr as *const core::ffi::c_void, len);
    }
}

/// N secret bytes on their own locked page(s). Each value gets whole pages so
/// unlocking one can never unlock another.
pub struct Locked<const N: usize> {
    ptr: NonNull<u8>,
    layout: Layout,
}

unsafe impl<const N: usize> Send for Locked<N> {}
unsafe impl<const N: usize> Sync for Locked<N> {}

impl<const N: usize> Locked<N> {
    pub fn zeroed() -> Self {
        let page = page_size();
        let layout = Layout::from_size_align(N.div_ceil(page).max(1) * page, page).expect("layout");
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).unwrap_or_else(|| std::alloc::handle_alloc_error(layout));
        lock_pages(ptr.as_ptr(), layout.size());
        Self { ptr, layout }
    }

    pub fn random() -> Self {
        let mut k = Self::zeroed();
        OsRng.fill_bytes(k.bytes_mut());
        k
    }

    pub fn from_bytes(b: &[u8; N]) -> Self {
        let mut k = Self::zeroed();
        k.bytes_mut().copy_from_slice(b);
        k
    }

    pub fn bytes(&self) -> &[u8; N] {
        unsafe { &*(self.ptr.as_ptr() as *const [u8; N]) }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8; N] {
        unsafe { &mut *(self.ptr.as_ptr() as *mut [u8; N]) }
    }
}

impl<const N: usize> Clone for Locked<N> {
    fn clone(&self) -> Self {
        Self::from_bytes(self.bytes())
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        unsafe {
            wipe(self.ptr.as_ptr(), self.layout.size());
            unlock_pages(self.ptr.as_ptr(), self.layout.size());
            std::alloc::dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Append-only history kept encrypted in RAM. A memory scan finds only
/// ciphertext; dropping it (a nuke) wipes the key and makes the rest noise.
///
/// Items may carry an id, to edit or remove them later, and may be `minor`
/// (notices such as "bob joined"): when the log is full, minor items beyond a
/// fifth of it go first, so notices can't push out what people said.
pub struct SealedLog {
    key: Locked<32>,
    items: VecDeque<Item>,
    minors: usize,
    cap: usize,
}

struct Item {
    /// 0: none.
    id: u64,
    minor: bool,
    nonce: [u8; 24],
    ct: Vec<u8>,
}

impl SealedLog {
    pub fn new(cap: usize) -> Self {
        Self { key: Locked::random(), items: VecDeque::new(), minors: 0, cap }
    }

    fn seal<T: Serialize>(&self, item: &T) -> ([u8; 24], Vec<u8>) {
        let plain = Zeroizing::new(postcard::to_allocvec(item).expect("serialize log item"));
        aead_encrypt(self.key.bytes(), &plain, b"commx-log").expect("seal log item")
    }

    fn open<T: DeserializeOwned>(&self, i: &Item) -> Option<T> {
        let plain = aead_decrypt(self.key.bytes(), &i.nonce, &i.ct, b"commx-log").ok()?;
        postcard::from_bytes(&plain).ok()
    }

    pub fn push<T: Serialize>(&mut self, item: &T) {
        self.push_as(0, false, item);
    }

    pub fn push_as<T: Serialize>(&mut self, id: u64, minor: bool, item: &T) {
        let (nonce, ct) = self.seal(item);
        self.items.push_back(Item { id, minor, nonce, ct });
        self.minors += minor as usize;
        while self.items.len() > self.cap {
            let at = if self.minors > self.cap / 5 {
                self.items.iter().position(|i| i.minor).unwrap_or(0)
            } else {
                0
            };
            if self.items.remove(at).is_some_and(|i| i.minor) {
                self.minors -= 1;
            }
        }
    }

    fn position(&self, id: u64) -> Option<usize> {
        if id == 0 {
            return None;
        }
        self.items.iter().rposition(|i| i.id == id)
    }

    pub fn get<T: DeserializeOwned>(&self, id: u64) -> Option<T> {
        self.open(&self.items[self.position(id)?])
    }

    /// Replace the item with this id. False if it's gone.
    pub fn replace<T: Serialize>(&mut self, id: u64, item: &T) -> bool {
        let Some(at) = self.position(id) else { return false };
        let (nonce, ct) = self.seal(item);
        self.items[at].nonce = nonce;
        self.items[at].ct = ct;
        true
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let Some(i) = self.position(id).and_then(|at| self.items.remove(at)) else { return false };
        self.minors -= i.minor as usize;
        true
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Decrypt items `skip_from_end..` counting back from the newest, newest last.
    /// Callers should drop the result as soon as it's used.
    pub fn tail<T: DeserializeOwned>(&self, max: usize, skip_from_end: usize) -> Vec<T> {
        let end = self.items.len().saturating_sub(skip_from_end);
        let start = end.saturating_sub(max);
        self.items.range(start..end).filter_map(|i| self.open(i)).collect()
    }

    pub fn all<T: DeserializeOwned>(&self) -> Vec<T> {
        self.tail(usize::MAX, 0)
    }
}

/// Newline-delimited reader that wipes its buffers (unlike `BufReader`, which
/// keeps the last few KiB of plaintext around indefinitely).
pub struct ZLines<R> {
    inner: R,
    buf: Zeroizing<Vec<u8>>,
    /// Bytes at the front already known to hold no newline.
    scanned: usize,
    max: usize,
}

impl<R: tokio::io::AsyncRead + Unpin> ZLines<R> {
    pub fn new(inner: R, max: usize) -> Self {
        Self { inner, buf: Zeroizing::new(Vec::new()), scanned: 0, max }
    }

    pub async fn next_line(&mut self) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
        use tokio::io::AsyncReadExt;
        loop {
            if let Some(i) = self.buf[self.scanned..].iter().position(|b| *b == b'\n') {
                let i = i + self.scanned;
                self.scanned = 0;
                let line = Zeroizing::new(self.buf[..i].to_vec());
                let len = self.buf.len();
                self.buf.copy_within(i + 1.., 0);
                let rest = len - (i + 1);
                self.buf[rest..].zeroize();
                self.buf.truncate(rest);
                return Ok(Some(line));
            }
            self.scanned = self.buf.len();
            if self.buf.len() > self.max {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
            }
            let mut chunk = Zeroizing::new([0u8; 4096]);
            let n = self.inner.read(&mut chunk[..]).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Process-level hardening. Call first thing in `main`.
/// Returns the steps that failed, with the OS error, so the caller can warn.
#[must_use = "a failed hardening step means keys can leak; report it"]
pub fn harden_process() -> Vec<(&'static str, std::io::Error)> {
    // Only unix has steps that can fail; elsewhere this stays empty.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut failed = Vec::new();
    #[cfg(unix)]
    unsafe {
        use std::io::Error;
        // Core dumps would contain keys and plaintext.
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
            failed.push(("core dumps", Error::last_os_error()));
        } else {
            // trust but verify, read the limit back
            let mut now = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
            if libc::getrlimit(libc::RLIMIT_CORE, &mut now) != 0 {
                failed.push(("core dumps", Error::last_os_error()));
            } else if now.rlim_cur != 0 {
                failed.push(("core dumps", Error::other("RLIMIT_CORE still nonzero")));
            }
        }
        // Linux: no ptrace/proc-mem access from same-uid processes, no dumps.
        #[cfg(target_os = "linux")]
        {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                failed.push(("not dumpable", Error::last_os_error()));
            } else if libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 {
                failed.push(("not dumpable", Error::other("process still dumpable")));
            }
        }
        // macOS release builds: refuse debugger attach.
        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        if libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) != 0 {
            failed.push(("deny debugger", Error::last_os_error()));
        }
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
        };
        // No Windows Error Reporting crash dialog / dump on fault.
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_roundtrip() {
        let k = Locked::<32>::random();
        let c = k.clone();
        assert_eq!(k.bytes(), c.bytes());
        assert_ne!(k.bytes(), &[0u8; 32]);
    }

    #[test]
    fn sealed_log_stores_ciphertext_only() {
        let mut log = SealedLog::new(3);
        for i in 0..5 {
            log.push(&format!("secret message {i}"));
        }
        assert_eq!(log.len(), 3);
        let all: Vec<String> = log.all();
        assert_eq!(all, vec!["secret message 2", "secret message 3", "secret message 4"]);
        let tail: Vec<String> = log.tail(1, 1);
        assert_eq!(tail, vec!["secret message 3"]);
        for i in &log.items {
            assert!(!i.ct.windows(6).any(|w| w == b"secret"));
        }
    }

    #[test]
    fn notices_cannot_push_out_messages() {
        let mut log = SealedLog::new(50);
        for i in 1..=30u64 {
            log.push_as(i, false, &format!("said {i}"));
        }
        for i in 0..1000 {
            log.push_as(0, true, &format!("notice {i}"));
        }
        let all: Vec<String> = log.all();
        assert_eq!(all.len(), 50);
        assert_eq!(all.iter().filter(|l| l.starts_with("said")).count(), 30);
        assert_eq!(all.last().unwrap(), "notice 999");
        // Messages still push out messages.
        for i in 31..=200u64 {
            log.push_as(i, false, &format!("said {i}"));
        }
        assert_eq!(log.len(), 50);
        assert!(log.get::<String>(1).is_none());
        assert!(log.minors <= 10);
    }

    #[test]
    fn items_can_be_replaced_and_removed_by_id() {
        let mut log = SealedLog::new(10);
        log.push_as(7, false, &"first".to_string());
        log.push_as(0, true, &"notice".to_string());
        assert!(log.replace(7, &"edited".to_string()));
        assert_eq!(log.get::<String>(7).unwrap(), "edited");
        assert!(log.remove(7));
        assert!(!log.remove(7) && !log.replace(7, &"x".to_string()));
        assert!(log.get::<String>(0).is_none(), "0 means no id");
        assert_eq!(log.all::<String>(), vec!["notice"]);
    }

    #[test]
    fn wipe_zeroes() {
        // Every alignment and length, and nothing outside the range.
        for start in 0..16 {
            for len in 0..=40 {
                let mut v = [0xAAu8; 64];
                unsafe { wipe(v.as_mut_ptr().add(start), len) };
                for (i, b) in v.iter().enumerate() {
                    let inside = (start..start + len).contains(&i);
                    assert_eq!(*b == 0, inside, "start {start}, len {len}, byte {i}");
                }
            }
        }
    }

    #[tokio::test]
    async fn zlines_splits() {
        let data: &[u8] = b"one\ntwo\npartial";
        let mut z = ZLines::new(data, 1024);
        assert_eq!(&**z.next_line().await.unwrap().unwrap(), b"one");
        assert_eq!(&**z.next_line().await.unwrap().unwrap(), b"two");
        assert!(z.next_line().await.unwrap().is_none());
    }

    #[cfg(unix)]
    #[cfg_attr(miri, ignore = "real process limits")]
    #[test]
    fn harden_disables_core_dumps() {
        let failed = harden_process();
        assert!(failed.is_empty(), "{failed:?}");
        let mut r = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) }, 0);
        assert_eq!(r.rlim_cur, 0);
    }
}
