//! One live link to a peer: its queues, and the tasks that move its frames.

use commx_core::wire::WireMsg;
use commx_core::RoomId;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

use crate::app::{with, App, PeerKind, Shared};
use crate::fading::Fading;
use crate::log::warn;
use crate::supervise::Panicked;
use crate::transport::{SecureReader, SecureWriter, SendError};
use crate::tunnel::{self, dgram, Lane, Life, Todo};
use crate::udp::UdpPath;

/// Outbound frames queued per connection before the peer counts as dead.
const PEER_QUEUE: usize = 512;
/// Bulk frames (file chunks) queued per connection (~2 MiB).
const BULK_QUEUE: usize = 64;
/// Voice frames queued per connection (~320 ms); late ones are dropped.
const MEDIA_QUEUE: usize = 16;
/// Member message rate limit: sustained per second, and burst.
const SUBMIT_RATE: f64 = 5.0;
const SUBMIT_BURST: f64 = 20.0;
/// Same for the small messages outside the log (joining and leaving calls).
const NOTICE_RATE: f64 = 1.0;
const NOTICE_BURST: f64 = 10.0;
/// Longest one frame may take to leave. A peer that stopped reading is gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// A message on its way out. Shared, so sending one block to fifty members
/// doesn't copy it fifty times.
pub type Outgoing = Arc<WireMsg>;
/// Who to send something to, and the queue that leads there.
pub type Targets = Vec<([u8; 32], mpsc::Sender<Outgoing>)>;

/// Sending halves of a connection's priority lanes.
pub(crate) struct Lanes {
    ctl: mpsc::Sender<Outgoing>,
    bulk: mpsc::Sender<Outgoing>,
    media: mpsc::Sender<Outgoing>,
    tunnels: Lane,
    dgrams: dgram::Queue,
}

impl Lanes {
    pub(crate) fn ctl(&self) -> mpsc::Sender<Outgoing> {
        self.ctl.clone()
    }
}

/// Receiving halves for the writer: (control, media, bulk, tunnels, datagrams).
pub(crate) type LaneRx = (
    mpsc::Receiver<Outgoing>,
    mpsc::Receiver<Outgoing>,
    mpsc::Receiver<Outgoing>,
    Lane,
    dgram::Queue,
);

/// The lanes of one connection: senders for the Peer, receivers for the writer.
pub(crate) fn lanes() -> (Lanes, LaneRx) {
    let (ctl, ctl_rx) = mpsc::channel(PEER_QUEUE);
    let (bulk, bulk_rx) = mpsc::channel(BULK_QUEUE);
    let (media, media_rx) = mpsc::channel(MEDIA_QUEUE);
    let (tunnels, dgrams) = (Lane::default(), Fading::new(dgram::QUEUE));
    let rx = (ctl_rx, media_rx, bulk_rx, tunnels.clone(), dgrams.clone());
    (Lanes { ctl, bulk, media, tunnels, dgrams }, rx)
}

/// One live connection. Dropping it closes the channel: the writer drains and
/// exits, and the dropped cancel sender stops the reader.
pub(crate) struct Peer {
    /// Tells this connection from an earlier one of the same member.
    pub conn: u64,
    tx: mpsc::Sender<Outgoing>,
    /// File chunks: awaited (backpressure) instead of try_send.
    bulk: mpsc::Sender<Outgoing>,
    /// Voice: try_send, and a full queue just drops the frame (it'd be late).
    media: mpsc::Sender<Outgoing>,
    /// Tunnels: each has its own line, and they take turns.
    pub tunnels: Lane,
    /// Datagrams that can't go over UDP.
    dgrams: dgram::Queue,
    pub last_seen: Instant,
    overflowed: AtomicBool,
    pub submits: Bucket,
    pub notices: Bucket,
    /// Tunnels they may open.
    pub opens: Bucket,
    /// Bytes of datagrams they may send.
    pub dgrams_in: Bucket,
    /// What the other end can do, as it said when joining.
    pub features: u64,
    /// UDP fast path for voice and datagrams (direct-TCP mode only).
    pub udp: Option<Box<UdpPath>>,
    _cancel: oneshot::Sender<()>,
}

impl Peer {
    pub fn new(lanes: Lanes, cancel: oneshot::Sender<()>, udp: Option<UdpPath>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let Lanes { ctl: tx, bulk, media, tunnels, dgrams } = lanes;
        Self {
            conn: NEXT.fetch_add(1, Ordering::Relaxed),
            tx,
            bulk,
            media,
            tunnels,
            dgrams,
            last_seen: Instant::now(),
            overflowed: AtomicBool::new(false),
            submits: Bucket::new(SUBMIT_RATE, SUBMIT_BURST),
            notices: Bucket::new(NOTICE_RATE, NOTICE_BURST),
            opens: Bucket::new(tunnel::OPEN_RATE, tunnel::OPEN_BURST),
            dgrams_in: Bucket::new(dgram::RATE, dgram::BURST_IN),
            features: 0,
            udp: udp.map(Box::new),
            _cancel: cancel,
        }
    }

    /// Stands in while there's no connection: whatever is sent goes nowhere.
    pub fn dead(last_seen: Instant) -> Self {
        let lane = || mpsc::channel(1).0;
        let lanes = Lanes {
            ctl: lane(),
            bulk: lane(),
            media: lane(),
            tunnels: Lane::default(),
            dgrams: Fading::new(1),
        };
        let mut p = Self::new(lanes, oneshot::channel().0, None);
        p.last_seen = last_seen;
        p
    }

    /// Never blocks. A peer that can't keep up is flagged and dropped on the
    /// next tick instead of growing memory without bound.
    pub fn send(&self, msg: impl Into<Outgoing>) {
        if self.tx.try_send(msg.into()).is_err() {
            self.overflowed.store(true, Ordering::Relaxed);
        }
    }

    /// Voice: UDP when that path is live, else the TCP media lane.
    pub fn send_media(&self, msg: Outgoing) {
        if self.udp.as_ref().is_some_and(|u| u.send_voice(&msg)) {
            return;
        }
        let _ = self.media.try_send(msg);
    }

    /// The same for a datagram, except that over TCP it's only sent if its
    /// turn comes in time.
    pub fn send_dgram(
        &self,
        room_id: RoomId,
        tunnel: [u8; 16],
        peer: [u8; 32],
        life: Life,
        data: Vec<u8>,
    ) {
        if let Some(u) = self.udp.as_ref().filter(|u| u.fresh()) {
            return u.send_dgram(tunnel, peer, life, data);
        }
        let msg = WireMsg::TunnelDgram { room_id, tunnel, peer, life: life as u8, data };
        self.dgrams.push(Some(life.time()), msg.into());
    }

    /// Is the fast path live?
    pub fn has_udp(&self) -> bool {
        self.udp.as_ref().is_some_and(|u| u.fresh())
    }

    /// Voice path in use: "udp" when the fast path is live, else "tcp".
    pub fn link(&self) -> &'static str {
        if self.has_udp() {
            "udp"
        } else {
            "tcp"
        }
    }

    pub fn bulk(&self) -> mpsc::Sender<Outgoing> {
        self.bulk.clone()
    }

    /// The control lane itself, to use after this peer is gone.
    pub fn sender(&self) -> mpsc::Sender<Outgoing> {
        self.tx.clone()
    }

    pub fn overflowed(&self) -> bool {
        self.overflowed.load(Ordering::Relaxed)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.tunnels.shut();
    }
}

/// Token bucket for what members may ask of the host.
pub(crate) struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    refilled: Instant,
}

impl Bucket {
    pub fn new(rate: f64, burst: f64) -> Self {
        Self { rate, burst, tokens: burst, refilled: Instant::now() }
    }

    pub fn take(&mut self) -> bool {
        self.take_some(1.0)
    }

    /// All of it or nothing.
    pub fn take_some(&mut self, n: f64) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.refilled).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + refill).min(self.burst);
        self.refilled = now;
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }
}

/// Control frames first, then voice, then datagrams, then file chunks and
/// tunnels, which take turns.
pub(crate) async fn writer_task(
    (mut ctl, mut media, mut bulk, tunnels, dgrams): LaneRx,
    mut w: SecureWriter,
) {
    let mut tunnels_first = false;
    loop {
        tunnels_first = !tunnels_first;
        let rest = async {
            // Never both closed: the tunnels' lane just goes quiet.
            if tunnels_first {
                tokio::select! { biased; m = tunnels.next() => m, Some(m) = bulk.recv() => m }
            } else {
                tokio::select! { biased; Some(m) = bulk.recv() => m, m = tunnels.next() => m }
            }
        };
        let msg = tokio::select! {
            biased;
            m = ctl.recv() => match m {
                Some(m) => m,
                None => break,
            },
            Some(m) = media.recv() => m,
            Some(m) = dgrams.next() => m,
            m = rest => m,
        };
        match tokio::time::timeout(WRITE_TIMEOUT, w.send(&msg)).await {
            Ok(Ok(())) => {}
            // Our own limits should have caught this one long before. Losing
            // it is better than losing everyone it was meant for.
            Ok(Err(SendError::TooLarge)) => warn("dropped a message too large to send"),
            Ok(Err(SendError::Broken(_))) | Err(_) => return,
        }
    }
    w.close().await;
}

/// What a message leaves to be done by somebody other than the node.
/// Short-lived, so its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Passed {
    /// Only the program understands it.
    Program(WireMsg),
    Tunnel(Todo),
}

/// The same, once the program has had its say.
enum Next<W> {
    Program(W),
    Tunnel(Todo),
}

pub(crate) async fn reader_loop<A: App>(
    shared: Shared<A>,
    mut r: SecureReader,
    mut cancel: oneshot::Receiver<()>,
    id: RoomId,
    from: PeerKind,
    conn: u64,
) {
    loop {
        tokio::select! {
            // Fires when the Peer is dropped (network ended / member removed).
            // Closing with something unread resets the connection, and the
            // last thing we said could be lost with it. So hear them out.
            _ = &mut cancel => return r.drain().await,
            res = r.recv() => match res {
                Ok(msg) => {
                    // Fault boundary: whatever a peer sends, a panic while
                    // handling it costs at most this network, never the node.
                    let next = with(&shared, Some(&id), |a| match a.node().on_wire(id, from, msg)? {
                        Passed::Tunnel(t) => Some(Next::Tunnel(t)),
                        Passed::Program(m) => a.on_message(id, from, m).map(Next::Program),
                    });
                    match next {
                        Ok(Some(Next::Program(w))) => A::work(&shared, id, from, w).await,
                        Ok(Some(Next::Tunnel(t))) => t.run(&shared, id).await,
                        Ok(None) => {}
                        Err(Panicked) => return,
                    }
                }
                Err(_) => {
                    let _ = with(&shared, Some(&id), |a| a.node().connection_lost(id, from, conn));
                    return;
                }
            },
        }
    }
}

/// Hand a bulk message to everyone at once. Returns who couldn't take it in
/// time.
pub async fn relay(targets: Targets, msg: Outgoing, wait: Duration) -> Vec<[u8; 32]> {
    let mut slow = tokio::task::JoinSet::new();
    for (pk, tx) in targets {
        // Usually there's room; only wait for those without.
        if let Err(mpsc::error::TrySendError::Full(m)) = tx.try_send(msg.clone()) {
            slow.spawn(async move {
                let late = tokio::time::timeout(wait, tx.send(m)).await.is_err();
                late.then_some(pk)
            });
        }
    }
    let mut out = Vec::new();
    while let Some(r) = slow.join_next().await {
        out.extend(r.ok().flatten());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::handshake;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn the_last_message_survives_unread_traffic() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(l.local_addr().unwrap()), l.accept());
        let (a, b) = (a.unwrap(), b.unwrap().0);
        let (a, b) = tokio::join!(handshake(Box::new(a), true), handshake(Box::new(b), false));
        let (mut a, b) = (a.unwrap(), b.unwrap());
        let (lanes, rxs) = lanes();
        let (stop, mut stopped) = oneshot::channel();
        let peer = Peer::new(lanes, stop, None);
        // Things b never gets to read, arriving before and after it leaves.
        for _ in 0..50 {
            a.writer.send(&WireMsg::Heartbeat).await.unwrap();
        }
        peer.send(WireMsg::Leave { room_id: [7; 16] });
        drop(peer);
        let _ = (&mut stopped).await;
        tokio::spawn(b.reader.drain());
        tokio::spawn(writer_task(rxs, b.writer));
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..50 {
            a.writer.send(&WireMsg::Heartbeat).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(matches!(a.reader.recv().await.unwrap(), WireMsg::Leave { .. }));
        // And then it does close.
        drop(a.writer);
        assert!(a.reader.recv().await.is_err());
    }
}
