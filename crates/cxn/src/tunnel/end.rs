//! One end of a tunnel: a task that does the handshake, proves who we are,
//! compares notes on the network with the other end, and then moves the
//! streams' data. The host in between sees none of it.

use commx_core::identity::{verify, Identity};
use commx_core::pq::Labels;
use commx_core::wire::{channel_binding, WireMsg, DATAGRAMS, KNOCKS};
use commx_core::RoomId;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::dgram::{self, Dgrams};
use super::direct;
use super::lane::{cost, Key, Lane, Payer};
use super::mux::{Frame, Mux};
use super::ports::Ports;
use super::{Compared, Gone, Greeting, MAX_RECORD};
use crate::app::{lock, pump, App, Event, Shared};
use crate::noise::{Handshake, Opener, Sealer, Session, TAG_LEN};

pub(super) const LABELS: Labels =
    Labels { secret: "cxn tunnel secret v0", i2r: "cxn tunnel i2r v0", r2i: "cxn tunnel r2i v0" };
/// Room for everything around a record in its outer frame, so that both kinds
/// of padding land on the same sizes.
const AROUND: usize = 96;
/// How long to wait for blocks the other end has seen and we haven't.
const CATCH_UP: Duration = Duration::from_secs(10);
/// A tunnel nobody has used for this long, for streams or datagrams, is closed.
const IDLE: Duration = Duration::from_secs(5 * 60);
/// Say something at least this often...
const ALIVE_EVERY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 });
/// ...and expect to hear something this often. A host that quietly stops
/// carrying a tunnel is noticed by this.
const DEAF: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 60 });

/// What the link brings.
pub(crate) enum In {
    Data(Vec<u8>),
    Close(u8),
}

/// The first record each end sends: the target's, then the opener's.
#[derive(Serialize, Deserialize)]
pub(super) struct Hello {
    /// Signs `channel_binding(h, "cxn-target" / "cxn-opener")`.
    pub sig: Vec<u8>,
    pub greeting: Greeting,
    /// What this end can do besides. Ends that say nothing here can't: the
    /// padding after their greeting reads as 0.
    pub features: u64,
}

/// What comes out of the handshake.
struct Up {
    sealer: Sealer,
    opener: Opener,
    theirs: Greeting,
    ours: Greeting,
    dgrams: Option<Dgrams>,
    knocks: bool,
}

/// The second: what comparing the other's greeting gave. Streams only after
/// both.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
enum Verdict {
    Same,
    CantTell,
    Different,
}

pub(crate) struct End<A> {
    pub shared: Shared<A>,
    pub id: RoomId,
    pub me: Arc<Identity>,
    pub opener: bool,
    pub tunnel: [u8; 16],
    pub mux: Arc<Mux>,
    pub ports: Arc<Ports>,
    pub inbox: mpsc::Receiver<In>,
    pub lane: Lane,
    /// How our link names this tunnel.
    pub key: Key,
    /// What the messages say it's about: nothing, on a direct link.
    pub about: RoomId,
    /// The next stop is the other end, so nobody lends us credit: it comes
    /// back when our link has taken a record.
    pub last_hop: bool,
    /// Without the host.
    pub direct: bool,
    pub limit: Duration,
}

/// Time to close it? `streams` and `dgrams`: since when there have been none.
/// New ones don't go to an `old` tunnel.
pub(super) fn unused(now: Instant, streams: Instant, dgrams: Option<Instant>, old: bool) -> bool {
    let longer = |t: Instant, than| now.saturating_duration_since(t) > than;
    let left = dgrams.is_none_or(|t| longer(t, if old { dgram::LEFT } else { IDLE }));
    left && (old || longer(streams, IDLE))
}

pub(super) fn prologue(id: &RoomId, from: &[u8; 32], to: &[u8; 32]) -> Vec<u8> {
    [b"cxn-tunnel-v0".as_slice(), id, from, to].concat()
}

impl<A> Drop for End<A> {
    /// Also when the task panicked: nobody may be left waiting.
    fn drop(&mut self) {
        self.lane.close(self.key, Gone::Closed.code());
        self.mux.end(Gone::Closed);
    }
}

impl<A: App> End<A> {
    /// `first`: the opener's first handshake message, if that isn't us.
    pub async fn run(mut self, first: Option<Vec<u8>>) {
        let mux = self.mux.clone();
        let why = tokio::select! {
            why = self.drive(first) => why,
            why = mux.over() => why,
        };
        let heard = matches!(why, Gone::Told(_));
        let why = why.plain();
        if !heard {
            self.lane.close(self.key, why.code());
        }
        mux.end(why);
        let mut app = lock(&self.shared);
        if let Some(net) = app.node().network_mut(&self.id) {
            net.tunnels.ends.remove(&(mux.who, self.tunnel));
        }
    }

    async fn drive(&mut self, first: Option<Vec<u8>>) -> Gone {
        let limit = self.limit;
        let up = tokio::time::timeout(limit, self.shake(first)).await;
        let Up { mut sealer, mut opener, theirs, ours, dgrams, knocks } = match up {
            Ok(Ok(up)) => up,
            Ok(Err(why)) => return why,
            Err(_) => return Gone::TimedOut,
        };
        if let Err(why) = self.agree(&mut sealer, &mut opener, theirs, ours).await {
            return why;
        }
        if let Some(d) = dgrams {
            let _ = self.mux.dgrams.set(d);
        }
        self.mux.knocks.store(knocks, std::sync::atomic::Ordering::Relaxed);
        self.mux.ready();
        match self.carry(sealer, opener).await {
            Ok(never) => match never {},
            Err(why) => why,
        }
    }

    fn send(&self, data: Vec<u8>, open: bool) {
        let cost = cost(&data);
        self.mux.charge(cost);
        let (room_id, (peer, tunnel)) = (self.about, self.key);
        let msg = if open {
            WireMsg::TunnelOpen { room_id, tunnel, peer, data }
        } else {
            WireMsg::TunnelData { room_id, tunnel, peer, data }
        };
        let payer = if self.last_hop { Payer::Own(self.mux.clone()) } else { Payer::Nobody };
        self.lane.push(self.key, msg, cost, payer);
    }

    fn seal(&self, sealer: &mut Sealer, what: &impl Serialize) -> Result<(), Gone> {
        let mut plain = Zeroizing::new(postcard::to_allocvec(what).map_err(|_| Gone::Broken)?);
        let size =
            commx_core::wire::padded_len(plain.len() + TAG_LEN + AROUND, MAX_RECORD + AROUND);
        plain.resize(size - TAG_LEN - AROUND, 0);
        self.send(sealer.seal(&plain).map_err(|_| Gone::Broken)?, false);
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>, Gone> {
        match self.inbox.recv().await {
            Some(In::Data(d)) => Ok(d),
            Some(In::Close(code)) => Err(Gone::Told(Box::new(Gone::from_close(code)))),
            None => Err(Gone::Unreachable),
        }
    }

    async fn open<T: for<'a> Deserialize<'a>>(&mut self, o: &mut Opener) -> Result<T, Gone> {
        let data = self.recv().await?;
        let plain = o.open(&data).map_err(|_| Gone::Broken)?;
        postcard::from_bytes(&plain).map_err(|_| Gone::Broken)
    }

    /// The handshake and both proofs.
    async fn shake(&mut self, first: Option<Vec<u8>>) -> Result<Up, Gone> {
        let broken = |_| Gone::Broken;
        let me = self.me.public().sign_pk;
        let who = self.mux.who;
        let (from, to) = if self.opener { (me, who) } else { (who, me) };
        let prologue = prologue(&self.id, &from, &to);
        let mut hs = Handshake::new(self.opener, &prologue).map_err(broken)?;
        if let Some(m) = first {
            hs.read(&m).map_err(broken)?;
        }
        let mut open = self.opener;
        while !hs.finished() {
            if hs.our_turn() {
                let m = hs.write().map_err(broken)?;
                self.send(m, std::mem::take(&mut open));
            } else {
                let m = self.recv().await?;
                hs.read(&m).map_err(broken)?;
            }
        }
        let Session { mut sealer, mut opener, hash, secret } =
            hs.finish(&LABELS).map_err(broken)?;

        let role = |opener: bool| if opener { "cxn-opener" } else { "cxn-target" };
        let (greeting, features) = {
            let mut app = lock(&self.shared);
            let node = app.node();
            let net = node.network(&self.id).ok_or(Gone::Closed)?;
            // Over Tor it would show our IP address.
            let not = if net.over_tor && !net.ip_shown() { KNOCKS } else { 0 };
            (net.greeting(), node.features & !not)
        };
        let sig = self.me.sign(&channel_binding(&hash, role(self.opener)));
        let hello = Hello { sig, greeting: greeting.clone(), features };
        // The target first: whoever opened a tunnel already said, by asking
        // for it, who they want to talk to.
        if !self.opener {
            self.seal(&mut sealer, &hello)?;
        }
        let theirs: Hello = self.open(&mut opener).await?;
        if !verify(&who, &channel_binding(&hash, role(!self.opener)), &theirs.sig) {
            return Err(Gone::Broken);
        }
        if self.opener {
            self.seal(&mut sealer, &hello)?;
        }
        let dgrams = (features & theirs.features & DATAGRAMS != 0)
            .then(|| Dgrams::new(&self.id, &self.tunnel, secret.bytes(), self.opener, self.direct));
        let knocks = features & theirs.features & KNOCKS != 0;
        Ok(Up { sealer, opener, theirs: theirs.greeting, ours: greeting, dgrams, knocks })
    }

    /// Did the host tell both of us the same about this network? Keeps
    /// reading meanwhile: a full inbox would hold up the link, and with it the
    /// blocks we may be waiting for.
    async fn agree(
        &mut self,
        sealer: &mut Sealer,
        opener: &mut Opener,
        greeting: Greeting,
        ours: Greeting,
    ) -> Result<(), Gone> {
        let give_up = Instant::now() + CATCH_UP;
        let too_late = tokio::time::sleep(CATCH_UP + self.limit);
        tokio::pin!(too_late);
        let mut look = tokio::time::interval(Duration::from_millis(50));
        let (mut mine, mut theirs) = (None, None);
        while mine.is_none() || theirs.is_none() {
            tokio::select! {
                v = self.open::<Verdict>(opener) => match v? {
                    _ if theirs.is_some() => return Err(Gone::Broken),
                    v => theirs = Some(v),
                },
                _ = look.tick(), if mine.is_none() => {
                    let res = {
                        let mut app = lock(&self.shared);
                        app.node().network(&self.id).ok_or(Gone::Closed)?.compare(&greeting)
                    };
                    let v = match res {
                        Compared::Behind if Instant::now() < give_up => continue,
                        Compared::Same => Verdict::Same,
                        Compared::CantTell => Verdict::CantTell,
                        // They've seen blocks that never got to us, or say so.
                        Compared::Behind | Compared::Different => Verdict::Different,
                    };
                    self.seal(sealer, &v)?;
                    mine = Some(v);
                },
                _ = &mut too_late => return Err(Gone::TimedOut),
            }
            if [mine, theirs].contains(&Some(Verdict::Different)) {
                self.with_net(|net, who| {
                    let name = net.name_of(&who).unwrap_or_default();
                    net.tell(Event::ListsDiffer { pk: who, name });
                });
                return Err(Gone::ListsDiffer);
            }
        }
        // The later of the points where the two were found to be the same.
        let mut same = Vec::new();
        same.extend((mine == Some(Verdict::Same)).then_some(greeting.next_seq));
        same.extend((theirs == Some(Verdict::Same)).then_some(ours.next_seq));
        if let Some(seq) = same.into_iter().max() {
            self.with_net(|net, who| net.confirm(who, seq));
        }
        Ok(())
    }

    fn with_net(&self, f: impl FnOnce(&mut crate::network::Network, [u8; 32])) {
        let mut app = lock(&self.shared);
        if let Some(net) = app.node().network_mut(&self.id) {
            f(net, self.mux.who);
        }
        pump(&mut *app);
    }

    async fn carry(
        &mut self,
        mut sealer: Sealer,
        mut opener: Opener,
    ) -> Result<std::convert::Infallible, Gone> {
        let mux = self.mux.clone();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (mut heard, mut said) = (Instant::now(), Instant::now());
        loop {
            tokio::select! {
                f = self.open::<Frame>(&mut opener) => {
                    heard = Instant::now();
                    match f? {
                        Frame::Direct(d) if !self.direct => {
                            direct::heard(&self.shared, self.id, &mux, d)
                        }
                        // We never said that we know this.
                        Frame::Knock(_) if !direct::knocks(&mux) => return Err(Gone::Broken),
                        Frame::Knock(k) if !self.direct => {
                            direct::knocked(&self.shared, self.id, &mux, k)
                        }
                        f => mux.on_frame(f, &self.ports)?,
                    }
                }
                f = mux.next_frame() => {
                    self.seal(&mut sealer, &f)?;
                    said = Instant::now();
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if now.duration_since(heard) > DEAF {
                        return Err(Gone::TimedOut);
                    }
                    if now.duration_since(said) > ALIVE_EVERY && mux.may_send() {
                        self.seal(&mut sealer, &Frame::Alive)?;
                        said = now;
                    }
                    if self.opener && !self.direct {
                        let ask = lock(&self.shared)
                            .node()
                            .network_mut(&self.id)
                            .and_then(|n| n.ask_direct(&mux));
                        if let Some(ask) = ask {
                            mux.say(Frame::Direct(ask));
                        }
                    }
                    let streams = mux.tick(now);
                    let dgrams = mux.dgrams.get().map(|d| d.quiet());
                    if streams.is_some_and(|t| unused(now, t, dgrams, self.opener && mux.old())) {
                        return Err(Gone::Closed);
                    }
                }
            }
        }
    }
}
