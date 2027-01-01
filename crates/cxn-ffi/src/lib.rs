//! cxn for programs that aren't written in Rust (CXN.md §9.1). The header for
//! them is `include/cxn.h`, made from this file by `tests/header.rs`.
//!
//! Every function here catches panics, checks its pointers for null, and leaves
//! the reason for a failure where [`cxn_last_error`] finds it. None of them runs
//! inside the caller's async runtime, if it has one: the work happens on ours.
#![allow(non_camel_case_types)]
#![deny(unsafe_op_in_unsafe_fn)]

mod queue;

use anyhow::{anyhow, Context as _};
use cxn::{Gone, Happening, Identity, Life, Net, Node, Offer, Options, TorOpts};
use queue::{Full, Queue, Taken};
use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::runtime::{Handle, Runtime};
use tokio::task::JoinHandle;

pub const CXN_OK: c_int = 0;
/// Anything without a code of its own; see cxn_last_error().
pub const CXN_FAILED: c_int = -1;
/// A pointer was NULL, text wasn't UTF-8, or a number has no meaning.
pub const CXN_BAD_ARGUMENT: c_int = -2;
/// Nothing came in time, or nobody answered.
pub const CXN_TIMED_OUT: c_int = -3;
/// The network is over, for us at least.
pub const CXN_ENDED: c_int = -4;
/// The member can't be reached right now.
pub const CXN_UNREACHABLE: c_int = -5;
/// Nothing listens there, or it isn't for us.
pub const CXN_REFUSED: c_int = -6;
/// Too many connections, or datagrams at once.
pub const CXN_TOO_MANY: c_int = -7;
/// A datagram holds at most CXN_MAX_DATAGRAM bytes.
pub const CXN_TOO_BIG: c_int = -8;
/// The host, or whoever we talk to, runs a version that can't do this.
pub const CXN_UNSUPPORTED: c_int = -9;
/// The other end closed it before it was open.
pub const CXN_CLOSED: c_int = -10;
/// Somebody broke the rules, perhaps the host. Tell your user.
pub const CXN_TAMPERED: c_int = -11;
/// The host told the two of you different things about who is in the network. It
/// may be lying. Tell your user.
pub const CXN_LISTS_DIFFER: c_int = -12;
/// A bug in cxn.
pub const CXN_BUG: c_int = -13;

/// The most that one datagram holds, in bytes.
pub const CXN_MAX_DATAGRAM: usize = 1200;
/// Room for a member's name, with the zero.
pub const CXN_NAME_SIZE: usize = 132;
/// Room for a member's address, with the zero.
pub const CXN_HOST_SIZE: usize = 132;
/// Room for what an event has to say, with the zero.
pub const CXN_TEXT_SIZE: usize = 256;

/// For cxn_options: datagrams go over TCP, too.
pub const CXN_NO_UDP: u32 = 1;

/// For cxn_create: ask before letting anyone in. See CXN_EVENT_KNOCK.
pub const CXN_APPROVE: u32 = 1;
/// For cxn_create: the network ends when any member drops, not only the host.
pub const CXN_ANY_MEMBER_ENDS_IT: u32 = 2;

/// `name` came in.
pub const CXN_EVENT_JOINED: c_int = 1;
/// `name` is gone.
pub const CXN_EVENT_LEFT: c_int = 2;
/// The link to `name` broke. They may come back.
pub const CXN_EVENT_AWAY: c_int = 3;
pub const CXN_EVENT_BACK: c_int = 4;
/// Our own link to the host broke, and we're trying to get back.
pub const CXN_EVENT_LOST: c_int = 5;
pub const CXN_EVENT_RECONNECTED: c_int = 6;
/// `name` was told something else about who is in the network: the host may be
/// lying. Tell your user.
pub const CXN_EVENT_LISTS_DIFFER: c_int = 7;
/// `name` waits to be let in, and `text` is their fingerprint. See cxn_answer().
pub const CXN_EVENT_KNOCK: c_int = 8;
/// The network is over, and `text` says why. The last event there is.
pub const CXN_EVENT_ENDED: c_int = 9;

/// For cxn_member.
pub const CXN_IS_HOST: u32 = 1;
/// For cxn_member: that's us.
pub const CXN_IS_ME: u32 = 2;
/// For cxn_member: what we send each other doesn't go through the host.
pub const CXN_IS_DIRECT: u32 = 4;
/// For cxn_member: others were told the same key for this name.
pub const CXN_IS_CONFIRMED: u32 = 8;
/// For cxn_member: that isn't over Tor, though this node uses Tor; see
/// cxn_show_ip().
pub const CXN_IS_SHOWN: u32 = 16;

/// Streams coming in that wait for cxn_accept(). More are refused.
const BACKLOG: usize = 64;
/// Datagrams that wait to be taken. After that the oldest are lost.
const DATAGRAMS: usize = 512;
const EVENTS: usize = 256;

/// An ordinary socket: an int on Unix and a SOCKET on Windows. Negative if it's
/// an error code instead.
pub type cxn_socket = isize;

/// Who someone is. Two are the same person if all bytes are.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cxn_key {
    pub bytes: [u8; 32],
}

/// How to start. Anything that's NULL or 0 is up to us.
#[repr(C)]
pub struct cxn_options {
    /// Where to take in members of networks we host, like "0.0.0.0:4790". By
    /// default any free port.
    pub listen: *const c_char,
    /// The address to put in invites, if others reach us at another one.
    pub advertise: *const c_char,
    /// The `tor` program, to do everything over Tor.
    pub tor: *const c_char,
    /// Where Tor keeps its files. Needed with `tor`.
    pub tor_dir: *const c_char,
    /// Direct links get through more routers if this STUN server, like
    /// "stun.example.com" or "192.0.2.1:3478", tells us where we're seen on the
    /// internet. Whoever runs it learns our IP address and when we try, also
    /// with `tor`. By default nobody is asked.
    pub stun: *const c_char,
    /// CXN_NO_UDP, or 0.
    pub flags: u32,
}

#[repr(C)]
pub struct cxn_member {
    /// What the host says they're called.
    pub name: [c_char; CXN_NAME_SIZE],
    /// What to type to reach them in other cxn programs: "bob.lounge", or an
    /// address made from their key.
    pub host: [c_char; CXN_HOST_SIZE],
    pub key: cxn_key,
    /// CXN_IS_HOST and the others.
    pub flags: u32,
}

#[repr(C)]
pub struct cxn_event {
    /// CXN_EVENT_JOINED or one of the others. Ignore those you don't know.
    pub kind: c_int,
    pub name: [c_char; CXN_NAME_SIZE],
    pub text: [c_char; CXN_TEXT_SIZE],
}

/// This process's place in any number of networks.
pub struct cxn_node {
    rt: Arc<Rt>,
    node: Mutex<Option<Node>>,
}

/// One network we're in.
pub struct cxn_net {
    rt: Arc<Rt>,
    net: Net,
    events: Source<Happening>,
}

/// Takes in streams on a port of a network.
pub struct cxn_listener {
    rt: Arc<Rt>,
    net: Net,
    offers: Source<Offer>,
}

/// A port of a network for datagrams.
pub struct cxn_datagrams {
    rt: Arc<Rt>,
    net: Net,
    port: Arc<cxn::Datagrams>,
    came: Source<cxn::Datagram>,
}

// ---- what goes wrong ----

struct Fail {
    code: c_int,
    why: String,
}

type Res<T> = Result<T, Fail>;

impl From<Gone> for Fail {
    fn from(gone: Gone) -> Self {
        let code = match &gone {
            Gone::Network(_) => CXN_ENDED,
            Gone::Off => CXN_UNSUPPORTED,
            Gone::Unreachable => CXN_UNREACHABLE,
            Gone::Refused | Gone::NoProgram => CXN_REFUSED,
            Gone::TooMany | Gone::TooFast => CXN_TOO_MANY,
            Gone::TimedOut => CXN_TIMED_OUT,
            Gone::Cancelled | Gone::Closed => CXN_CLOSED,
            Gone::Broken => CXN_TAMPERED,
            Gone::TooBig => CXN_TOO_BIG,
            Gone::ListsDiffer => CXN_LISTS_DIFFER,
            Gone::Told(why) => return Fail::from((**why).clone()),
        };
        let why = match gone {
            // "Tunnels are off here" isn't what a program did wrong.
            Gone::Off => "they, or the host, have a version that can't do this".into(),
            gone => gone.to_string(),
        };
        Fail { code, why }
    }
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        match e.downcast::<Gone>() {
            Ok(gone) => gone.into(),
            Err(e) => Fail { code: CXN_FAILED, why: format!("{e:#}") },
        }
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        anyhow!(e).into()
    }
}

fn bad(why: &str) -> Fail {
    Fail { code: CXN_BAD_ARGUMENT, why: why.into() }
}

thread_local! {
    static LAST: RefCell<CString> = RefCell::default();
}

fn remember(why: &str) {
    let why = CString::new(why.replace('\0', "")).unwrap_or_default();
    // Not there while the thread is ending.
    let _ = LAST.try_with(|l| *l.borrow_mut() = why);
}

/// Run `f` where a panic can't get out, and turn what went wrong into a code.
fn guard<T>(f: impl FnOnce() -> Res<T>) -> Result<T, c_int> {
    let fail = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(t)) => return Ok(t),
        Ok(Err(fail)) => fail,
        Err(_) => Fail { code: CXN_BUG, why: "a bug in cxn".into() },
    };
    remember(&fail.why);
    Err(fail.code)
}

fn code(f: impl FnOnce() -> Res<()>) -> c_int {
    guard(f).map_or_else(|code| code, |()| CXN_OK)
}

fn text(f: impl FnOnce() -> Res<String>) -> *mut c_char {
    let made = guard(|| CString::new(f()?).map_err(|_| bad("text with a zero in it")));
    made.map_or(std::ptr::null_mut(), CString::into_raw)
}

fn socket(f: impl FnOnce() -> Res<std::net::TcpStream>) -> cxn_socket {
    guard(f).map_or_else(|code| code as cxn_socket, into_raw)
}

#[cfg(unix)]
fn into_raw(s: std::net::TcpStream) -> cxn_socket {
    std::os::fd::IntoRawFd::into_raw_fd(s) as cxn_socket
}

#[cfg(windows)]
fn into_raw(s: std::net::TcpStream) -> cxn_socket {
    std::os::windows::io::IntoRawSocket::into_raw_socket(s) as cxn_socket
}

#[cfg(unix)]
fn raw(s: &std::net::TcpStream) -> cxn_socket {
    std::os::fd::AsRawFd::as_raw_fd(s) as cxn_socket
}

#[cfg(windows)]
fn raw(s: &std::net::TcpStream) -> cxn_socket {
    std::os::windows::io::AsRawSocket::as_raw_socket(s) as cxn_socket
}

// ---- what comes in through pointers ----

/// # Safety
/// `p` is null or points to a `T` that outlives `'a`.
unsafe fn get<'a, T>(p: *const T) -> Res<&'a T> {
    unsafe { p.as_ref() }.ok_or_else(|| bad("a pointer is NULL"))
}

/// # Safety
/// `p` is null or may be written to.
unsafe fn put<T>(p: *mut T, value: T) -> Res<()> {
    if p.is_null() {
        return Err(bad("a pointer is NULL"));
    }
    // Written, not assigned: what was there never was a T.
    unsafe { p.write(value) };
    Ok(())
}

/// # Safety
/// `p` is null or points to text with a zero at its end, for as long as `'a`.
unsafe fn words<'a>(p: *const c_char) -> Res<&'a str> {
    unsafe { maybe(p) }?.ok_or_else(|| bad("a text is NULL"))
}

/// # Safety
/// As with [`words`].
unsafe fn maybe<'a>(p: *const c_char) -> Res<Option<&'a str>> {
    if p.is_null() {
        return Ok(None);
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str();
    s.map(Some).map_err(|_| bad("a text isn't UTF-8"))
}

/// # Safety
/// `p` is null or came from [`Box::into_raw`], and nobody uses it any more.
unsafe fn free<T>(p: *mut T) {
    if !p.is_null() {
        let it = unsafe { Box::from_raw(p) };
        let _ = guard(|| {
            drop(it);
            Ok(())
        });
    }
}

fn boxed<T>(it: T) -> *mut T {
    Box::into_raw(Box::new(it))
}

/// As much of it as fits, with a zero at the end.
fn fixed<const N: usize>(s: &str) -> [c_char; N] {
    let mut out = [0; N];
    let mut n = s.len().min(N - 1);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    for (o, b) in out.iter_mut().zip(&s.as_bytes()[..n]) {
        *o = *b as c_char;
    }
    out
}

fn limit(ms: c_int) -> Option<Duration> {
    u64::try_from(ms).ok().map(Duration::from_millis)
}

// ---- our threads ----

/// Shared by everything that comes from one node. Stopped with the node, not with
/// the last of the others: a program that frees its node expects it to be gone.
struct Rt {
    handle: Handle,
    all: Mutex<Option<Runtime>>,
}

impl Rt {
    fn start() -> std::io::Result<Arc<Self>> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("cxn")
            .enable_all()
            .build()?;
        Ok(Arc::new(Self { handle: rt.handle().clone(), all: Mutex::new(Some(rt)) }))
    }

    fn stop(&self) {
        let rt = self.all.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(rt) = rt {
            rt.shutdown_timeout(Duration::from_secs(1));
        }
    }

    /// Wait here for something that runs over there.
    fn wait<T: Send + 'static>(&self, f: impl Future<Output = T> + Send + 'static) -> Res<T> {
        let mut f = Box::pin(f);
        {
            // Most datagrams are gone at the first try, without a detour.
            let _in = self.handle.enter();
            if let Poll::Ready(t) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                return Ok(t);
            }
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.handle.spawn(async move { tx.send(f.await) });
        rx.recv().map_err(|_| self.gone())
    }

    /// Why a task went away without an answer.
    fn gone(&self) -> Fail {
        match &*self.all.lock().unwrap_or_else(|e| e.into_inner()) {
            None => Fail { code: CXN_ENDED, why: "the node was freed".into() },
            Some(_) => Fail { code: CXN_BUG, why: "a bug in cxn".into() },
        }
    }
}

/// A queue, and the task that fills it.
struct Source<T> {
    rt: Arc<Rt>,
    queue: Arc<Queue<T>>,
    task: Option<JoinHandle<()>>,
}

impl<T: Send + 'static> Source<T> {
    fn new<F>(rt: &Arc<Rt>, queue: Queue<T>, fill: impl FnOnce(Feed<T>) -> F) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let queue = Arc::new(queue);
        let task = rt.handle.spawn(fill(Feed(queue.clone())));
        Self { rt: rt.clone(), queue, task: Some(task) }
    }

    fn take(&self, ms: c_int) -> Res<Option<T>> {
        match self.queue.take(limit(ms)) {
            Taken::Item(t) => Ok(Some(t)),
            Taken::Nothing => Err(Fail { code: CXN_TIMED_OUT, why: "nothing yet".into() }),
            Taken::Over => Ok(None),
        }
    }
}

impl<T> Drop for Source<T> {
    fn drop(&mut self) {
        // Wait for it: it holds the port, which the program may want again.
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = self.rt.wait(task);
        }
    }
}

/// However the task ends, whoever waits is told.
struct Feed<T>(Arc<Queue<T>>);

impl<T> Drop for Feed<T> {
    fn drop(&mut self) {
        self.0.end();
    }
}

fn over(rt: &Rt, net: &Net) -> Fail {
    let net = net.clone();
    match rt.wait(async move { net.ended().await }) {
        Ok(why) => Gone::Network(why).into(),
        Err(gone) => gone,
    }
}

// ---- anywhere ----

/// The version of the library, like "0.9.0".
#[no_mangle]
pub extern "C" fn cxn_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// What went wrong with the last call on this thread that failed. Good until the
/// next one that fails.
#[no_mangle]
pub extern "C" fn cxn_last_error() -> *const c_char {
    LAST.try_with(|l| l.borrow().as_ptr()).unwrap_or(c"".as_ptr())
}

/// Free text that the library returned. NULL is fine.
///
/// # Safety
/// It came from this library and is freed once.
#[no_mangle]
pub unsafe extern "C" fn cxn_string_free(text: *mut c_char) {
    if !text.is_null() {
        drop(unsafe { CString::from_raw(text) });
    }
}

// ---- nodes ----

/// Start a node. `options` may be NULL.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_start(options: *const cxn_options, node: *mut *mut cxn_node) -> c_int {
    code(|| {
        unsafe { put(node, std::ptr::null_mut()) }?;
        let mut b = Node::builder();
        if let Some(o) = unsafe { options.as_ref() } {
            if let Some(at) = unsafe { maybe(o.listen) }? {
                b = b.listen(at);
            }
            if let Some(at) = unsafe { maybe(o.advertise) }? {
                b = b.advertise(at);
            }
            if let Some(bin) = unsafe { maybe(o.tor) }? {
                let dir = unsafe { maybe(o.tor_dir) }?.ok_or_else(|| bad("tor needs tor_dir"))?;
                let opts = TorOpts { bin: bin.into(), bridges: vec![], transports: vec![] };
                b = b.tor(opts, dir);
            }
            if let Some(server) = unsafe { maybe(o.stun) }? {
                b = b.stun(server);
            }
            if o.flags & !CXN_NO_UDP != 0 {
                return Err(bad("unknown flags"));
            }
            if o.flags & CXN_NO_UDP != 0 {
                b = b.no_udp();
            }
        }
        let rt = Rt::start()?;
        let started = rt.wait(b.start()).and_then(|r| Ok(r?));
        match started {
            Ok(n) => unsafe { put(node, boxed(cxn_node { rt, node: Mutex::new(Some(n)) })) },
            Err(e) => {
                rt.stop();
                Err(e)
            }
        }
    })
}

/// End every network this node is in, and free it. Streams that are still open
/// are cut, so let the other end finish first. What came from this node has to be
/// freed as well, before or after. NULL is fine.
///
/// # Safety
/// It came from cxn_start() and is freed once.
#[no_mangle]
pub unsafe extern "C" fn cxn_node_free(node: *mut cxn_node) {
    if let Some(n) = unsafe { node.as_ref() } {
        let _ = guard(|| {
            let inner = n.node.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(inner) = inner {
                let _ = n.rt.wait(inner.close());
            }
            n.rt.stop();
            Ok(())
        });
    }
    unsafe { free(node) }
}

fn the_node(n: &cxn_node) -> Res<Node> {
    let node = n.node.lock().unwrap_or_else(|e| e.into_inner());
    node.clone().ok_or_else(|| Fail { code: CXN_ENDED, why: "the node was freed".into() })
}

/// Where others reach us, or how far Tor is.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_status(node: *const cxn_node) -> *mut c_char {
    text(|| Ok(the_node(unsafe { get(node) }?)?.status()))
}

/// Ask the router to let people from the internet in, for the networks we host,
/// until the node is freed. Do it before cxn_create() and cxn_invite(): invites
/// made from then on have the address, so whoever sees one learns it. Takes a
/// few seconds.
///
/// CXN_OK if it's open, and CXN_UNREACHABLE if not; asking again later may help.
/// `said` gets a sentence for the user either way. It may be NULL; free it with
/// cxn_string_free().
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_open_port(node: *const cxn_node, said: *mut *mut c_char) -> c_int {
    code(|| {
        if !said.is_null() {
            unsafe { put(said, std::ptr::null_mut()) }?;
        }
        let n = unsafe { get(node) }?;
        let it = the_node(n)?;
        let reach = n.rt.wait(async move { it.open_port().await })??;
        if !said.is_null() {
            unsafe { put(said, text(|| Ok(reach.to_string()))) }?;
        }
        if reach.v4.is_ok() || reach.v6_open {
            return Ok(());
        }
        Err(Fail { code: CXN_UNREACHABLE, why: reach.to_string() })
    })
}

// ---- networks ----

fn entered(rt: &Arc<Rt>, net: Net) -> *mut cxn_net {
    let mut rx = net.events();
    let events = Source::new(rt, Queue::new(EVENTS, Full::LoseOldest), |feed| async move {
        use tokio::sync::broadcast::error::RecvError::{Closed, Lagged};
        loop {
            match rx.recv().await {
                Ok(e) => feed.0.push(e),
                Err(Lagged(_)) => {}
                Err(Closed) => return,
            }
        }
    });
    boxed(cxn_net { rt: rt.clone(), net, events })
}

/// Host a new network called `name`, as `me`. It ends when we leave.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_create(
    node: *const cxn_node,
    me: *const c_char,
    name: *const c_char,
    flags: u32,
    net: *mut *mut cxn_net,
) -> c_int {
    code(|| {
        unsafe { put(net, std::ptr::null_mut()) }?;
        let n = unsafe { get(node) }?;
        let (me, name) = unsafe { (words(me)?, words(name)?) };
        if flags & !(CXN_APPROVE | CXN_ANY_MEMBER_ENDS_IT) != 0 {
            return Err(bad("unknown flags"));
        }
        let mut opts = Options::new(name);
        opts.approve = flags & CXN_APPROVE != 0;
        opts.any_member_ends_it = flags & CXN_ANY_MEMBER_ENDS_IT != 0;
        let (inner, me) = (the_node(n)?, Identity::generate(me));
        let made = n.rt.wait(async move { inner.create(me, opts).await })??;
        unsafe { put(net, entered(&n.rt, made)) }
    })
}

/// Join a network with an invite, as `me`. `password` is NULL unless the invite
/// needs one. If the host wants to approve of us first, this waits for that.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_join(
    node: *const cxn_node,
    me: *const c_char,
    invite: *const c_char,
    password: *const c_char,
    net: *mut *mut cxn_net,
) -> c_int {
    code(|| {
        unsafe { put(net, std::ptr::null_mut()) }?;
        let n = unsafe { get(node) }?;
        let (me, invite) = unsafe { (words(me)?, words(invite)?.to_string()) };
        let password = unsafe { maybe(password) }?.map(str::to_string);
        let (inner, me) = (the_node(n)?, Identity::generate(me));
        let joined =
            n.rt.wait(
                async move { inner.join_with(me, &invite, password.as_deref(), || ()).await },
            )??;
        unsafe { put(net, entered(&n.rt, joined)) }
    })
}

/// Leave. If we host it, it ends for everyone. The handle still has to be freed.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_leave(net: *const cxn_net) -> c_int {
    code(|| {
        let n = unsafe { get(net) }?;
        let _in = n.rt.handle.enter();
        n.net.leave();
        Ok(())
    })
}

/// Free the handle. That doesn't leave the network: cxn_leave() does. NULL is
/// fine.
///
/// # Safety
/// It came from this library and is freed once.
#[no_mangle]
pub unsafe extern "C" fn cxn_net_free(net: *mut cxn_net) {
    unsafe { free(net) }
}

/// Host: make an invite for `uses` people that is good for `seconds`. 0 is one
/// person, and ten minutes. Free it with cxn_string_free().
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_invite(net: *const cxn_net, seconds: u32, uses: u32) -> *mut c_char {
    text(|| {
        let n = unsafe { get(net) }?;
        let ttl = (seconds > 0).then(|| Duration::from_secs(seconds.into()));
        Ok(n.net.invite(ttl, (uses > 0).then_some(uses))?)
    })
}

/// Host: let someone in who waits (CXN_EVENT_KNOCK), or with 0 turn them away.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_answer(
    net: *const cxn_net,
    name: *const c_char,
    let_in: c_int,
) -> c_int {
    code(|| {
        let n = unsafe { get(net) }?;
        let _in = n.rt.handle.enter();
        Ok(n.net.answer(unsafe { words(name) }?, let_in != 0)?)
    })
}

/// Host: take someone out. Unless `ban` is 0, their key can't come back. They
/// can with a new key and a new invite.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_remove(net: *const cxn_net, who: *const cxn_key, ban: c_int) -> c_int {
    code(|| {
        let n = unsafe { get(net) }?;
        let _in = n.rt.handle.enter();
        Ok(n.net.remove(&unsafe { get(who) }?.bytes, ban != 0)?)
    })
}

/// Who is in the network. Writes at most `room` of them to `members` and returns
/// how many there are, which may be more. With a `room` of 0 it only counts.
///
/// # Safety
/// `members` has space for `room` of them.
#[no_mangle]
pub unsafe extern "C" fn cxn_members(
    net: *const cxn_net,
    members: *mut cxn_member,
    room: usize,
) -> c_int {
    let res = guard(|| {
        let n = unsafe { get(net) }?;
        if members.is_null() && room > 0 {
            return Err(bad("a pointer is NULL"));
        }
        let all = n.net.members();
        for (i, m) in all.iter().take(room).enumerate() {
            let flag = |yes: bool, f: u32| if yes { f } else { 0 };
            let one = cxn_member {
                name: fixed(&m.name),
                host: fixed(&m.host),
                key: cxn_key { bytes: m.key },
                flags: flag(m.is_host, CXN_IS_HOST)
                    | flag(m.is_me, CXN_IS_ME)
                    | flag(m.direct, CXN_IS_DIRECT)
                    | flag(m.shown, CXN_IS_SHOWN)
                    | flag(!m.confirmed_by.is_empty(), CXN_IS_CONFIRMED),
            };
            unsafe { members.add(i).write(one) };
        }
        Ok(c_int::try_from(all.len()).unwrap_or(c_int::MAX))
    });
    res.unwrap_or_else(|code| code)
}

/// A member's key, by name.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_find(
    net: *const cxn_net,
    name: *const c_char,
    who: *mut cxn_key,
) -> c_int {
    code(|| {
        let bytes = unsafe { get(net) }?.net.find(unsafe { words(name) }?)?;
        unsafe { put(who, cxn_key { bytes }) }
    })
}

/// The number to compare with a member, in person or on a call. If both see the
/// same, nobody sits between you. Free it with cxn_string_free().
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_safety_number(
    net: *const cxn_net,
    who: *const cxn_key,
) -> *mut c_char {
    text(|| {
        let (n, who) = unsafe { (get(net)?, get(who)?) };
        Ok(n.net.safety_number(&who.bytes)?)
    })
}

/// Connect directly to members who allow it too, instead of through the host.
/// They then learn your IP address, and you theirs. Over Tor nobody does, and it's
/// on from the start. 0 turns it off, and cuts what's open on direct links.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_allow_direct(net: *const cxn_net, yes: c_int) -> c_int {
    code(|| {
        let n = unsafe { get(net) }?;
        let _in = n.rt.handle.enter();
        n.net.allow_direct(yes != 0);
        Ok(())
    })
}

/// Over Tor only: let members who allow the same learn your IP address, the host
/// included, and learn theirs. Then you can connect without Tor in between, even
/// if neither could be reached from outside. It takes a public IPv6 address on
/// both ends, or `stun`. 0 takes it back, and cuts what's open on such links. An
/// error on a node that doesn't use Tor: there cxn_allow_direct() is all it
/// takes.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_show_ip(net: *const cxn_net, yes: c_int) -> c_int {
    code(|| {
        let n = unsafe { get(net) }?;
        let _in = n.rt.handle.enter();
        n.net.show_ip(yes != 0)?;
        Ok(())
    })
}

/// The next thing that happened since we came in. Returns CXN_TIMED_OUT if
/// nothing did in time, and CXN_ENDED after CXN_EVENT_ENDED.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_next_event(
    net: *const cxn_net,
    timeout_ms: c_int,
    event: *mut cxn_event,
) -> c_int {
    code(|| {
        let n = unsafe { get(net) }?;
        if event.is_null() {
            return Err(bad("a pointer is NULL"));
        }
        let e = n.events.take(timeout_ms)?.ok_or_else(|| over(&n.rt, &n.net))?;
        let (kind, name, text) = match e {
            Happening::Joined { name } => (CXN_EVENT_JOINED, name, String::new()),
            Happening::Left { name } => (CXN_EVENT_LEFT, name, String::new()),
            Happening::Away { name } => (CXN_EVENT_AWAY, name, String::new()),
            Happening::Back { name } => (CXN_EVENT_BACK, name, String::new()),
            Happening::Lost => (CXN_EVENT_LOST, String::new(), String::new()),
            Happening::Reconnected => (CXN_EVENT_RECONNECTED, String::new(), String::new()),
            Happening::ListsDiffer { name } => (CXN_EVENT_LISTS_DIFFER, name, String::new()),
            Happening::Knock { name, fingerprint } => (CXN_EVENT_KNOCK, name, fingerprint),
            Happening::Ended { reason } => (CXN_EVENT_ENDED, String::new(), reason),
            // New in cxn, and not known here yet. Programs ignore it.
            _ => (0, String::new(), String::new()),
        };
        unsafe { put(event, cxn_event { kind, name: fixed(&name), text: fixed(&text) }) }
    })
}

/// A socket to give to poll() or select(): it's readable while cxn_next_event()
/// has something to say. Don't read from it or close it. It's gone with the
/// network's handle.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_events_socket(net: *const cxn_net) -> cxn_socket {
    bell(|| Ok(&unsafe { get(net) }?.events.queue))
}

fn bell<'a, T: 'a>(f: impl FnOnce() -> Res<&'a Arc<Queue<T>>>) -> cxn_socket {
    guard(|| Ok(f()?.with_bell(raw)?)).unwrap_or_else(|code| code as cxn_socket)
}

// ---- streams ----

/// Open a stream to a port of the member called `name`. It's yours: read, write
/// and close it like any TCP socket. If it's cut, reading and writing fail with
/// ECONNRESET or EPIPE. An end without an error is one the other side meant.
///
/// On Linux, writing to a stream that was cut raises SIGPIPE, as with any socket:
/// ignore that signal or use send() with MSG_NOSIGNAL.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_connect(
    net: *const cxn_net,
    name: *const c_char,
    port: u16,
) -> cxn_socket {
    socket(|| {
        let n = unsafe { get(net) }?;
        let who = n.net.find(unsafe { words(name) }?)?;
        connect(n, who, port)
    })
}

/// The same, by key.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_connect_key(
    net: *const cxn_net,
    who: *const cxn_key,
    port: u16,
) -> cxn_socket {
    socket(|| unsafe { connect(get(net)?, get(who)?.bytes, port) })
}

fn connect(n: &cxn_net, who: [u8; 32], port: u16) -> Res<std::net::TcpStream> {
    let net = n.net.clone();
    let stream = n.rt.wait(async move { net.connect_key(&who, port).await })??;
    let _in = n.rt.handle.enter();
    Ok(stream.into_socket()?)
}

/// Take in streams on a port of the network, from every member. It has nothing to
/// do with the ports of this machine.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_listen(
    net: *const cxn_net,
    port: u16,
    listener: *mut *mut cxn_listener,
) -> c_int {
    code(|| {
        unsafe { put(listener, std::ptr::null_mut()) }?;
        let n = unsafe { get(net) }?;
        let mut l = n.net.listen(port)?;
        let offers = Source::new(&n.rt, Queue::new(BACKLOG, Full::LoseNewest), |feed| async move {
            while let Some(offer) = l.offer().await {
                feed.0.push(offer);
            }
        });
        let made = cxn_listener { rt: n.rt.clone(), net: n.net.clone(), offers };
        unsafe { put(listener, boxed(made)) }
    })
}

/// The next stream that comes in, as from cxn_connect(). `who` is the key of the
/// member who opened it, which is proven; it may be NULL. Returns CXN_TIMED_OUT if
/// none came in time.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_accept(
    listener: *const cxn_listener,
    timeout_ms: c_int,
    who: *mut cxn_key,
) -> cxn_socket {
    socket(|| {
        let l = unsafe { get(listener) }?;
        let until = limit(timeout_ms).map(|t| std::time::Instant::now() + t);
        let mut left = timeout_ms;
        loop {
            let offer = l.offers.take(left)?.ok_or_else(|| over(&l.rt, &l.net))?;
            if let Some(stream) = offer.accept() {
                let peer = stream.peer();
                let _in = l.rt.handle.enter();
                let socket = stream.into_socket()?;
                if !who.is_null() {
                    unsafe { put(who, cxn_key { bytes: peer }) }?;
                }
                return Ok(socket);
            }
            // They gave up while it waited here. On to the next one.
            if let Some(t) = until {
                let ms = t.saturating_duration_since(std::time::Instant::now()).as_millis();
                left = c_int::try_from(ms).unwrap_or(c_int::MAX);
            }
        }
    })
}

/// A socket to give to poll() or select(): it's readable while a stream waits, or
/// when none will come any more. Don't read from it or close it. It's gone with
/// the listener.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_listener_socket(listener: *const cxn_listener) -> cxn_socket {
    bell(|| Ok(&unsafe { get(listener) }?.offers.queue))
}

/// Stop taking in streams. Those that were accepted stay open. NULL is fine.
///
/// # Safety
/// It came from this library and is freed once.
#[no_mangle]
pub unsafe extern "C" fn cxn_listener_free(listener: *mut cxn_listener) {
    unsafe { free(listener) }
}

// ---- datagrams ----

/// Send and take in datagrams on a port of the network, for what is better lost
/// than late. Port 0 is any free one. What we send is worth having for `life_ms`:
/// 50, 100, 250 or 1000. After that, whoever still holds it throws it out.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_datagrams_open(
    net: *const cxn_net,
    port: u16,
    life_ms: c_int,
    datagrams: *mut *mut cxn_datagrams,
) -> c_int {
    code(|| {
        unsafe { put(datagrams, std::ptr::null_mut()) }?;
        let n = unsafe { get(net) }?;
        let is_it = |l: &Life| i128::from(life_ms) == l.time().as_millis() as i128;
        let life = Life::ALL.into_iter().find(is_it);
        let life = life.ok_or_else(|| bad("a datagram's life is 50, 100, 250 or 1000 ms"))?;
        let port = Arc::new(n.net.datagrams(port, life)?);
        let from = port.clone();
        let came = Source::new(&n.rt, Queue::new(DATAGRAMS, Full::LoseOldest), |feed| async move {
            while let Some(d) = from.recv().await {
                feed.0.push(d);
            }
        });
        let made = cxn_datagrams { rt: n.rt.clone(), net: n.net.clone(), port, came };
        unsafe { put(datagrams, boxed(made)) }
    })
}

/// The port that others see them come from, and send to.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_datagrams_port(datagrams: *const cxn_datagrams) -> c_int {
    guard(|| Ok(c_int::from(unsafe { get(datagrams) }?.port.port()))).unwrap_or_else(|code| code)
}

/// Send one. The first to a member waits until there's a way to them, which can
/// take seconds; later ones don't wait. CXN_OK doesn't mean that it arrived.
///
/// # Safety
/// `bytes` points to `size` bytes, and the others are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_datagrams_send(
    datagrams: *const cxn_datagrams,
    to: *const cxn_key,
    port: u16,
    bytes: *const u8,
    size: usize,
) -> c_int {
    code(|| {
        let (d, to) = unsafe { (get(datagrams)?, get(to)?.bytes) };
        let bytes = match size {
            0 => Vec::new(),
            _ if bytes.is_null() => return Err(bad("a pointer is NULL")),
            _ => unsafe { std::slice::from_raw_parts(bytes, size) }.to_vec(),
        };
        let from = d.port.clone();
        Ok(d.rt.wait(async move { from.send_to(&to, port, &bytes).await })??)
    })
}

/// Take the next one. Returns its size, which can be 0, and writes at most `room`
/// bytes of it to `bytes`: with CXN_MAX_DATAGRAM nothing is ever cut off. `from`
/// and `port` say where it came from, and where an answer goes; they may be NULL.
/// Returns CXN_TIMED_OUT if none came in time.
///
/// # Safety
/// `bytes` has space for `room` bytes, and the others are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_datagrams_recv(
    datagrams: *const cxn_datagrams,
    timeout_ms: c_int,
    bytes: *mut u8,
    room: usize,
    from: *mut cxn_key,
    port: *mut u16,
) -> c_int {
    let res = guard(|| {
        let d = unsafe { get(datagrams) }?;
        if bytes.is_null() && room > 0 {
            return Err(bad("a pointer is NULL"));
        }
        let one = d.came.take(timeout_ms)?.ok_or_else(|| over(&d.rt, &d.net))?;
        let n = one.bytes.len().min(room);
        if n > 0 {
            unsafe { std::ptr::copy_nonoverlapping(one.bytes.as_ptr(), bytes, n) };
        }
        if !from.is_null() {
            unsafe { put(from, cxn_key { bytes: one.from }) }?;
        }
        if !port.is_null() {
            unsafe { put(port, one.port) }?;
        }
        Ok(c_int::try_from(one.bytes.len()).context("too long")?)
    });
    res.unwrap_or_else(|code| code)
}

/// A socket to give to poll() or select(): it's readable while there's a datagram
/// to take, or when none will come any more. Don't read from it or close it. It's
/// gone with the handle.
///
/// # Safety
/// Pointers are NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn cxn_datagrams_socket(datagrams: *const cxn_datagrams) -> cxn_socket {
    bell(|| Ok(&unsafe { get(datagrams) }?.came.queue))
}

/// Free the port. NULL is fine.
///
/// # Safety
/// It came from this library and is freed once.
#[no_mangle]
pub unsafe extern "C" fn cxn_datagrams_free(datagrams: *mut cxn_datagrams) {
    unsafe { free(datagrams) }
}

const _: () = assert!(CXN_MAX_DATAGRAM == cxn::MAX_DATAGRAM);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_between_letters() {
        let read = |s: &[c_char]| {
            let b: Vec<u8> = s.iter().map(|c| *c as u8).collect();
            CStr::from_bytes_until_nul(&b).unwrap().to_str().unwrap().to_string()
        };
        assert_eq!(read(&fixed::<4>("abc")), "abc");
        assert_eq!(read(&fixed::<4>("abcd")), "abc");
        assert_eq!(read(&fixed::<4>("abü")), "ab");
        assert_eq!(read(&fixed::<1>("ü")), "");
        // The longest there are: 32 letters, and two labels with a dot.
        assert!("\u{10FFFF}".repeat(32).len() < CXN_NAME_SIZE);
        const { assert!(63 + 1 + 63 < CXN_HOST_SIZE) };
    }

    #[test]
    fn a_panic_becomes_a_code() {
        assert_eq!(code(|| panic!("oh no")), CXN_BUG);
        let rt = Rt::start().unwrap();
        let res = rt.wait(async {
            tokio::task::yield_now().await;
            panic!("over there")
        });
        assert_eq!(res.map_or_else(|f: Fail| f.code, |()| 0), CXN_BUG);
        rt.stop();
        let res = rt.wait(std::future::pending::<()>());
        assert_eq!(res.map_or_else(|f| f.code, |()| 0), CXN_ENDED);
    }
}
