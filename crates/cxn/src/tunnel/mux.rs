//! The streams inside one tunnel (CXN.md §6): what's buffered, who may send
//! how much, and [`Stream`], which programs read and write.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{watch, Notify};

use super::dgram::Dgrams;
use super::direct::{Direct, Knock};
use super::ports::Ports;
use super::{Gone, MAX_AGE, MAX_DATA, MAX_RECORD, TUNNEL_CREDIT};
use crate::link::Bucket;

/// What one tunnel record holds once the tunnel is up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Frame {
    Open {
        stream: u32,
        port: u16,
    },
    Accept {
        stream: u32,
    },
    Data {
        stream: u32,
        bytes: Vec<u8>,
    },
    Credit {
        stream: u32,
        bytes: u32,
    },
    /// No more data from this side.
    Fin {
        stream: u32,
    },
    Reset {
        stream: u32,
        code: u8,
    },
    /// Still here.
    Alive,
    /// About a link without the host.
    Direct(Direct),
    /// The same, between ends that both can knock.
    Knock(Knock),
}

pub(crate) const CANCELLED: u8 = 0;
pub(crate) const REFUSED: u8 = 1;
pub(crate) const UNREACHABLE: u8 = 2;
pub(crate) const TOO_MANY: u8 = 3;

/// Streams open at once in one tunnel.
pub(crate) const MAX_STREAMS: usize = 256;
/// New ones the other end may open: sustained per second, and burst.
const OPEN_RATE: f64 = 50.0;
const OPEN_BURST: f64 = 100.0;
/// What the other end may send on a stream nobody has read from yet, so
/// streams that are ignored stay cheap.
const FIRST_CREDIT: u32 = 64 * 1024;
/// And once somebody has, for the first few streams at a time: enough to keep
/// a distant download going, not enough to fill anyone's memory.
const FULL_CREDIT: u32 = 1024 * 1024;
const MAX_GROWN: usize = 16;
/// Credit goes back in steps of this.
const STEP: u32 = 32 * 1024;
/// More than anyone could mean.
const MAX_CREDIT: u32 = 16 * 1024 * 1024;
/// With less link credit than this left, bulk data waits, so that what's
/// small (a keystroke, a request) needn't.
const RESERVE: u32 = 4 * MAX_RECORD as u32;
const SMALL: usize = 2048;
/// Written by the program, not yet sent.
const OUT_BUF: usize = 64 * 1024;
/// Answers waiting to go out. An end that provokes more isn't reading them.
const MAX_ANSWERS: usize = 1024;
/// A stream the program let go of gets this long to finish.
const LINGER: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Phase {
    Setup,
    Ready,
    Over(Gone),
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    /// We asked for it.
    Asked,
    /// They did, and the program hasn't taken it yet.
    Offered,
    Open,
}

#[derive(Clone, Copy, PartialEq)]
enum Fin {
    No,
    Wanted,
    Sent,
}

struct One {
    stage: Stage,
    inbox: VecDeque<u8>,
    /// What they may still send.
    window: u32,
    /// Read by the program, not yet given back.
    owed: u32,
    grown: bool,
    fin_in: bool,
    out: VecDeque<u8>,
    /// What we may still send.
    credit: u32,
    fin_out: Fin,
    over: Option<Gone>,
    /// The program let go of it.
    dropped: Option<Instant>,
    queued: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl One {
    fn new(stage: Stage) -> Self {
        Self {
            stage,
            inbox: VecDeque::new(),
            window: FIRST_CREDIT,
            owed: 0,
            grown: false,
            fin_in: false,
            out: VecDeque::new(),
            credit: FIRST_CREDIT,
            fin_out: Fin::No,
            over: None,
            dropped: None,
            queued: false,
            reader: None,
            writer: None,
        }
    }

    fn finished(&self) -> bool {
        self.over.is_some() || (self.fin_in && self.fin_out == Fin::Sent)
    }

    fn has_work(&self) -> bool {
        self.over.is_none()
            && self.stage == Stage::Open
            && ((self.owed >= STEP && !self.fin_in)
                || (!self.out.is_empty() && self.credit > 0)
                || (self.fin_out == Fin::Wanted && self.out.is_empty()))
    }

    /// Is its next frame a big one?
    fn is_bulk(&self) -> bool {
        (self.owed < STEP || self.fin_in) && self.out.len() > SMALL
    }

    fn wake(&mut self) {
        self.reader.take().into_iter().chain(self.writer.take()).for_each(Waker::wake);
    }

    /// It ended early. What arrived in full can still be read.
    fn end(&mut self, why: Gone) {
        if self.finished() {
            return;
        }
        self.over = Some(why);
        self.out = VecDeque::new();
        if !self.fin_in {
            self.inbox = VecDeque::new();
        }
        self.wake();
    }
}

struct State {
    /// What we may still give the link.
    credit: u32,
    streams: HashMap<u32, One>,
    turns: VecDeque<u32>,
    answers: VecDeque<Frame>,
    next_out: u32,
    last_in: u32,
    opens: Bucket,
    /// No streams since.
    quiet: Instant,
}

impl State {
    fn queue(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id) {
            if s.has_work() && !std::mem::replace(&mut s.queued, true) {
                self.turns.push_back(id);
            }
        }
    }

    /// Forget streams that both the program and the other end are done with.
    fn tidy(&mut self, id: u32) {
        if self.streams.get(&id).is_some_and(|s| s.dropped.is_some() && s.finished()) {
            self.streams.remove(&id);
            self.quiet = Instant::now();
        }
    }

    fn active(&self) -> usize {
        self.streams.values().filter(|s| !s.finished()).count()
    }
}

/// One end of a tunnel, shared by the task that runs it and its streams.
pub(crate) struct Mux {
    /// We opened the tunnel, so our streams have odd numbers.
    opener: bool,
    pub who: [u8; 32],
    pub born: Instant,
    retired: AtomicBool,
    phase: watch::Sender<Phase>,
    st: Mutex<State>,
    /// For the task: something may be ready to go out.
    wake: Notify,
    /// Set before it's ready, if both ends know datagrams.
    pub dgrams: OnceLock<Dgrams>,
    /// The same, if both can connect at the same moment.
    pub knocks: AtomicBool,
    /// How often they said where they'd knock.
    #[cfg(test)]
    pub told: std::sync::atomic::AtomicU32,
    /// Datagrams that came by QUIC.
    #[cfg(test)]
    pub beside: std::sync::atomic::AtomicU32,
}

impl Mux {
    pub fn new(opener: bool, who: [u8; 32]) -> Arc<Self> {
        Arc::new(Self {
            opener,
            who,
            born: Instant::now(),
            retired: AtomicBool::new(false),
            phase: watch::Sender::new(Phase::Setup),
            st: Mutex::new(State {
                credit: TUNNEL_CREDIT,
                streams: HashMap::new(),
                turns: VecDeque::new(),
                answers: VecDeque::new(),
                next_out: if opener { 1 } else { 2 },
                last_in: 0,
                opens: Bucket::new(OPEN_RATE, OPEN_BURST),
                quiet: Instant::now(),
            }),
            wake: Notify::new(),
            dgrams: OnceLock::new(),
            knocks: AtomicBool::new(false),
            #[cfg(test)]
            told: Default::default(),
            #[cfg(test)]
            beside: Default::default(),
        })
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// It only finishes what it has.
    pub fn old(&self) -> bool {
        self.retired.load(std::sync::atomic::Ordering::Relaxed) || self.born.elapsed() >= MAX_AGE
    }

    /// No matter its age.
    pub fn retire(&self) {
        self.retired.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub fn streams(&self) -> usize {
        self.st().active()
    }

    pub fn opener(&self) -> bool {
        self.opener
    }

    /// Something about the tunnel itself.
    pub fn say(&self, f: Frame) {
        if self.phase() == Phase::Ready {
            let _ = self.answer(self.st(), f);
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase.borrow().clone()
    }

    pub fn ready(&self) {
        self.phase.send_if_modified(|p| {
            let first = *p == Phase::Setup;
            if first {
                *p = Phase::Ready;
            }
            first
        });
        self.wake.notify_one();
    }

    /// The tunnel is over, and every stream in it. The first reason counts.
    pub fn end(&self, why: Gone) {
        let first = self.phase.send_if_modified(|p| {
            let first = !matches!(p, Phase::Over(_));
            if first {
                *p = Phase::Over(why.clone());
            }
            first
        });
        if first {
            let mut st = self.st();
            st.turns.clear();
            st.answers.clear();
            st.streams.values_mut().for_each(|s| s.end(why.clone()));
            st.streams.retain(|_, s| s.dropped.is_none());
            drop(st);
            self.wake.notify_one();
        }
    }

    /// Up, or the reason why not.
    pub async fn settled(&self) -> Result<(), Gone> {
        let mut rx = self.phase.subscribe();
        let phase = rx.wait_for(|p| *p != Phase::Setup).await.map(|p| p.clone());
        match phase {
            Ok(Phase::Over(why)) => Err(why),
            _ => Ok(()),
        }
    }

    pub async fn over(&self) -> Gone {
        let mut rx = self.phase.subscribe();
        let phase = rx.wait_for(|p| matches!(p, Phase::Over(_))).await.map(|p| p.clone());
        match phase {
            Ok(Phase::Over(why)) => why,
            _ => Gone::Closed,
        }
    }

    // The link's side.

    /// Credit for records that have moved on.
    pub fn grant(&self, bytes: u32) {
        let mut st = self.st();
        // A host that gives too much only fools itself; its queue pays.
        st.credit = st.credit.saturating_add(bytes).min(TUNNEL_CREDIT);
        drop(st);
        self.wake.notify_one();
    }

    pub fn charge(&self, bytes: u32) {
        let mut st = self.st();
        st.credit = st.credit.saturating_sub(bytes);
    }

    /// The next frame, once there is one and we may send it.
    pub async fn next_frame(&self) -> Frame {
        loop {
            if let Some(f) = self.pop() {
                return f;
            }
            self.wake.notified().await;
        }
    }

    /// Is there credit for one more record of any size?
    pub fn may_send(&self) -> bool {
        self.st().credit >= MAX_RECORD as u32
    }

    pub(super) fn pop(&self) -> Option<Frame> {
        let mut st = self.st();
        if st.credit < MAX_RECORD as u32 {
            return None;
        }
        if let Some(f) = st.answers.pop_front() {
            return Some(f);
        }
        let low = st.credit < RESERVE;
        for _ in 0..st.turns.len() {
            let stream = st.turns.pop_front()?;
            let Some(s) = st.streams.get_mut(&stream) else { continue };
            if low && s.is_bulk() {
                st.turns.push_back(stream);
                continue;
            }
            s.queued = false;
            if !s.has_work() {
                continue;
            }
            let frame = if s.owed >= STEP && !s.fin_in {
                let bytes = std::mem::take(&mut s.owed);
                s.window += bytes;
                Frame::Credit { stream, bytes }
            } else if !s.out.is_empty() {
                let n = s.out.len().min(MAX_DATA).min(s.credit as usize);
                s.credit -= n as u32;
                let bytes = s.out.drain(..n).collect();
                if let Some(w) = s.writer.take() {
                    w.wake();
                }
                Frame::Data { stream, bytes }
            } else {
                s.fin_out = Fin::Sent;
                Frame::Fin { stream }
            };
            // Let go of by the program: once everything is out, tell the
            // other end that nobody is listening either.
            if s.fin_out == Fin::Sent && s.dropped.is_some() && !s.fin_in {
                s.over = Some(Gone::Cancelled);
                st.answers.push_back(Frame::Reset { stream, code: CANCELLED });
            }
            st.queue(stream);
            st.tidy(stream);
            return Some(frame);
        }
        None
    }

    /// Something the other end sent. An error is one no honest end causes.
    pub fn on_frame(self: &Arc<Self>, frame: Frame, ports: &Ports) -> Result<(), Gone> {
        let broken = Err(Gone::Broken);
        if let Frame::Open { stream, port } = frame {
            return self.on_open(stream, port, ports);
        }
        let mut st = self.st();
        let (Frame::Accept { stream }
        | Frame::Data { stream, .. }
        | Frame::Credit { stream, .. }
        | Frame::Fin { stream }
        | Frame::Reset { stream, .. }) = frame
        else {
            return Ok(());
        };
        let ours = (stream % 2 == 1) == self.opener;
        let known = if ours { stream < st.next_out } else { stream <= st.last_in };
        if stream == 0 || !known {
            return broken;
        }
        // Over for us, and they may not have heard yet.
        let Some(s) = st.streams.get_mut(&stream).filter(|s| s.over.is_none()) else {
            return Ok(());
        };
        if s.stage != Stage::Open && !matches!(frame, Frame::Accept { .. } | Frame::Reset { .. }) {
            return broken;
        }
        match frame {
            Frame::Accept { .. } => {
                if s.stage != Stage::Asked {
                    return broken;
                }
                s.stage = Stage::Open;
                s.wake();
            }
            Frame::Data { bytes, .. } => {
                let n = bytes.len() as u32;
                if s.fin_in || n > s.window {
                    return broken;
                }
                s.window -= n;
                if s.dropped.is_none() {
                    s.inbox.extend(&bytes);
                    if let Some(w) = s.reader.take() {
                        w.wake();
                    }
                }
            }
            Frame::Credit { bytes, .. } => {
                s.credit = match s.credit.checked_add(bytes) {
                    Some(c) if c <= MAX_CREDIT => c,
                    _ => return broken,
                };
            }
            Frame::Fin { .. } => {
                if std::mem::replace(&mut s.fin_in, true) {
                    return broken;
                }
                if let Some(w) = s.reader.take() {
                    w.wake();
                }
            }
            Frame::Reset { code, .. } => s.end(Gone::from_reset(code)),
            Frame::Open { .. } | Frame::Alive | Frame::Direct(_) | Frame::Knock(_) => {}
        }
        st.queue(stream);
        st.tidy(stream);
        drop(st);
        self.wake.notify_one();
        Ok(())
    }

    fn on_open(self: &Arc<Self>, stream: u32, port: u16, ports: &Ports) -> Result<(), Gone> {
        // Looked up whatever the answer will be, so refusals look alike.
        let listener = ports.find(port, &self.who);
        let mut st = self.st();
        // Theirs to number, and each number only once.
        if stream == 0 || (stream % 2 == 1) == self.opener || stream <= st.last_in {
            return Err(Gone::Broken);
        }
        st.last_in = stream;
        let code = if !st.opens.take() || st.active() >= MAX_STREAMS {
            Some(TOO_MANY)
        } else if listener.is_none() {
            Some(REFUSED)
        } else {
            None
        };
        if let Some(code) = code {
            return self.answer(st, Frame::Reset { stream, code });
        }
        st.streams.insert(stream, One::new(Stage::Offered));
        drop(st);
        // Without our lock: a stream that isn't taken is dropped right here.
        let offered = Stream { mux: self.clone(), id: stream };
        if let Some(Err(e)) = listener.map(|l| l.try_send(offered)) {
            e.into_inner().refuse(UNREACHABLE);
        }
        Ok(())
    }

    fn answer(&self, mut st: MutexGuard<'_, State>, f: Frame) -> Result<(), Gone> {
        if st.answers.len() >= MAX_ANSWERS {
            return Err(Gone::Broken);
        }
        st.answers.push_back(f);
        drop(st);
        self.wake.notify_one();
        Ok(())
    }

    /// Now and then: give up on streams that won't finish. Returns since when
    /// there are none.
    pub fn tick(&self, now: Instant) -> Option<Instant> {
        let mut st = self.st();
        let stuck: Vec<u32> = st
            .streams
            .iter()
            .filter(|(_, s)| s.dropped.is_some_and(|t| now.duration_since(t) > LINGER))
            .map(|(id, _)| *id)
            .collect();
        for stream in stuck {
            st.streams.remove(&stream);
            st.quiet = now;
            st.answers.push_back(Frame::Reset { stream, code: CANCELLED });
        }
        self.wake.notify_one();
        (st.active() == 0).then_some(st.quiet)
    }

    // The program's side.

    pub fn has_room(&self) -> bool {
        self.st().active() < MAX_STREAMS
    }

    /// Ask for a stream to `port`. It's open once [`Stream::opened`] says so.
    pub fn open(self: &Arc<Self>, port: u16) -> Result<Stream, Gone> {
        let mut st = self.st();
        if let Phase::Over(why) = self.phase() {
            return Err(why);
        }
        let stream = st.next_out;
        if st.active() >= MAX_STREAMS || st.answers.len() >= MAX_ANSWERS {
            return Err(Gone::TooMany);
        }
        // Four billion streams; still, never one number twice.
        st.next_out = stream.checked_add(2).ok_or(Gone::Closed)?;
        st.streams.insert(stream, One::new(Stage::Asked));
        st.answers.push_back(Frame::Open { stream, port });
        drop(st);
        self.wake.notify_one();
        Ok(Stream { mux: self.clone(), id: stream })
    }
}

/// A connection to a program on another member's machine, or from one. Reads
/// and writes like a TCP stream; dropping it closes it after what was written
/// has been sent.
pub struct Stream {
    mux: Arc<Mux>,
    id: u32,
}

impl Stream {
    /// The signing key of the member at the other end, proven by a signature.
    pub fn peer(&self) -> [u8; 32] {
        self.mux.who
    }

    pub(crate) async fn opened(&self) -> Result<(), Gone> {
        std::future::poll_fn(|cx| {
            let mut st = self.mux.st();
            let Some(s) = st.streams.get_mut(&self.id) else {
                return Poll::Ready(Err(Gone::Closed));
            };
            match (s.stage, &s.over) {
                (Stage::Asked, Some(why)) => Poll::Ready(Err(why.clone())),
                (Stage::Asked, None) => {
                    s.reader = Some(cx.waker().clone());
                    Poll::Pending
                }
                // Even if it's over by now: a quick answer may be all in, and
                // reading tells the rest.
                _ => Poll::Ready(Ok(())),
            }
        })
        .await
    }

    /// Take a stream the other end opened. False if they've given up on it.
    pub(crate) fn accept(&self) -> bool {
        let mut st = self.mux.st();
        let Some(s) = st.streams.get_mut(&self.id).filter(|s| s.over.is_none()) else {
            return false;
        };
        s.stage = Stage::Open;
        self.mux.answer(st, Frame::Accept { stream: self.id }).is_ok()
    }

    pub(crate) fn refuse(self, code: u8) {
        self.mux.drop_stream(self.id, code);
    }

    /// Stop here and now, so the other end can't take it for an ordinary end.
    pub fn cut(self) {
        let mut st = self.mux.st();
        if let Some(s) = st.streams.get_mut(&self.id).filter(|s| !s.finished()) {
            s.end(Gone::Cancelled);
            st.answers.push_back(Frame::Reset { stream: self.id, code: CANCELLED });
            st.queue(self.id);
        }
        drop(st);
        self.mux.wake.notify_one();
    }

    /// `f` also hears whether this stream may have more credit than at first.
    fn with<T>(
        &self,
        f: impl FnOnce(&mut One, bool) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut st = self.mux.st();
        let new = st.streams.get(&self.id).is_some_and(|s| !s.grown);
        let may_grow =
            new && st.streams.values().filter(|s| s.grown && !s.finished()).count() < MAX_GROWN;
        let Some(s) = st.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(Gone::Closed.into()));
        };
        let res = f(s, may_grow);
        st.queue(self.id);
        let work = !st.turns.is_empty();
        drop(st);
        if work {
            self.mux.wake.notify_one();
        }
        res
    }
}

impl Mux {
    /// `code` is for one that was never taken.
    fn drop_stream(&self, id: u32, code: u8) {
        let mut st = self.st();
        let Some(s) = st.streams.get_mut(&id).filter(|s| s.dropped.is_none()) else { return };
        s.dropped = Some(Instant::now());
        if !s.finished() {
            // Unread data means the program walked off in the middle.
            let reset = match s.stage {
                Stage::Offered => Some(code),
                Stage::Asked => Some(CANCELLED),
                Stage::Open => (!s.inbox.is_empty() && !s.fin_in).then_some(CANCELLED),
            };
            if let Some(code) = reset {
                s.end(Gone::Cancelled);
                st.answers.push_back(Frame::Reset { stream: id, code });
            } else if s.fin_out == Fin::No {
                s.fin_out = Fin::Wanted;
            } else if s.fin_out == Fin::Sent {
                // They're still talking, to nobody.
                s.end(Gone::Cancelled);
                st.answers.push_back(Frame::Reset { stream: id, code: CANCELLED });
            }
            st.queue(id);
        }
        st.tidy(id);
        drop(st);
        self.wake.notify_one();
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.mux.drop_stream(self.id, REFUSED);
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.with(|s, may_grow| {
            if !s.inbox.is_empty() {
                let mut n = 0;
                let (a, b) = s.inbox.as_slices();
                for part in [a, b] {
                    let k = part.len().min(buf.remaining());
                    buf.put_slice(&part[..k]);
                    n += k;
                }
                s.inbox.drain(..n);
                s.owed += n as u32;
                if n > 0 && may_grow && !std::mem::replace(&mut s.grown, true) {
                    s.owed += FULL_CREDIT - FIRST_CREDIT;
                }
                return Poll::Ready(Ok(()));
            }
            if s.fin_in || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(why) = &s.over {
                return Poll::Ready(Err(why.clone().into()));
            }
            s.reader = Some(cx.waker().clone());
            Poll::Pending
        })
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(|s, _| {
            if let Some(why) = &s.over {
                return Poll::Ready(Err(why.clone().into()));
            }
            if s.fin_out != Fin::No {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let n = buf.len().min(OUT_BUF.saturating_sub(s.out.len()));
            if n == 0 && !buf.is_empty() {
                s.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            s.out.extend(&buf[..n]);
            Poll::Ready(Ok(n))
        })
    }

    /// Like TCP: what was written is on its way.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|s, _| {
            if s.over.is_none() && s.fin_out == Fin::No {
                s.fin_out = Fin::Wanted;
            }
            Poll::Ready(Ok(()))
        })
    }
}
