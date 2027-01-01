//! Rooms handed over from IP to a radio link (SPEC §18, text only).
//!
//! The room is joined over IP as usual. When the host runs `/radio`, it
//! sends a signed `RadioGo` naming its chain head, drops its IP peers and
//! continues on the radio; members check the head, switch over, and from
//! then on ignore their IP connection. One radio room per node at a time,
//! so the node's airtime budget is that room's.

use anyhow::{anyhow, bail, Result};
use commx_core::identity::verify;
use commx_core::ipc::ChatLine;
use commx_core::room::MAX_RADIO_GRACE_SECS;
use commx_core::secmem::Locked;
use commx_core::text::clean_text;
use commx_core::wire::{radio_go_bytes, WireMsg};
use commx_core::RoomId;
use commx_radio::link::{self, LinkSpec};
use commx_radio::packet::unix_hour;
use commx_radio::{Event, LoRa, Member, Radio, Setup, MAX_TEXT};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::state::{lock, Daemon, Shared};
use cxn::engine::supervise::contain;

/// `--radio` settings.
#[derive(Clone, Debug)]
pub struct RadioOpts {
    /// Link spec, e.g. `rnode:/dev/ttyACM0,freq=869525000` or `udp:...`.
    pub link: String,
    /// Share of airtime this node may use, in percent. `None`: the region's
    /// limit, or 1 without a region.
    pub budget_pct: Option<f64>,
    /// Kill-switch grace window once a room is on radio.
    pub grace_secs: u64,
}

pub struct RadioHw {
    tx: mpsc::Sender<Vec<u8>>,
    lora: LoRa,
    budget: f64,
    grace_secs: u64,
}

/// Shortest grace window a radio room accepts. Real links want minutes;
/// tests use seconds.
pub const MIN_RADIO_GRACE: u64 = 4;

pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Open the link and start listening. Returns a label for the startup log.
pub async fn start(shared: Shared, opts: &RadioOpts) -> Result<String> {
    let spec = LinkSpec::parse(&opts.link)?;
    let budget_pct = opts.budget_pct.unwrap_or_else(|| spec.default_budget_pct());
    if !(budget_pct > 0.0 && budget_pct <= 100.0) {
        bail!("--radio-budget must be in (0, 100] percent");
    }
    let mut l = link::open(&spec).await?;
    let lora = spec.lora();
    lock(&shared).radio = Some(RadioHw {
        tx: l.tx,
        lora,
        budget: budget_pct / 100.0,
        grace_secs: opts.grace_secs.max(MIN_RADIO_GRACE),
    });
    tokio::spawn(async move {
        loop {
            tokio::select! {
                pkt = l.rx.recv() => match pkt {
                    Some(pkt) => lock(&shared).on_radio_packet(&pkt),
                    None => break,
                },
                Some(news) = l.notices.recv() => {
                    crate::say(format!("commxd: {news}"));
                    lock(&shared).radio_notice(&news);
                }
            }
        }
        crate::say("commxd: radio link closed");
    });
    let what = match &spec {
        LinkSpec::Rnode { path, freq_hz, .. } => {
            format!("RNode {path} at {:.3} MHz", *freq_hz as f64 / 1e6)
        }
        LinkSpec::Udp { bind, .. } => format!("simulated radio on udp {bind}"),
    };
    Ok(format!("{what}, SF{} {} kHz, airtime budget {}%", lora.sf, lora.bw_hz / 1000, budget_pct))
}

impl Daemon {
    fn on_radio(&self) -> bool {
        self.rooms().any(|(_, chat)| chat.radio.is_some())
    }

    /// Host: move a room onto the radio. Members follow on `RadioGo`.
    pub fn radio_handover(&mut self, room_id: &RoomId) -> Result<()> {
        let hw = self
            .radio
            .as_ref()
            .ok_or_else(|| anyhow!("this node has no radio (start commxd with --radio)"))?;
        let grace = hw.grace_secs.min(MAX_RADIO_GRACE_SECS);
        if self.on_radio() {
            bail!("a room is already on the radio (one at a time)");
        }
        let net = self.node().network(room_id).ok_or_else(|| anyhow!("no such room"))?;
        if !net.is_host() {
            bail!("only the host can move the room to radio");
        }
        let head = net.head();
        let hour = unix_hour(unix_ms());
        let sig = net.me().sign(&radio_go_bytes(room_id, &head, grace, hour));
        if net.anyone_away() {
            bail!("someone is reconnecting; wait until they're back or gone");
        }
        // A fresh key per member, sent only down that member's channel: the
        // radio's pairwise keys then inherit the channel's post-quantum
        // protection instead of resting on static X25519.
        let mut pair_keys = Vec::new();
        let mut go = Vec::new();
        for (i, m) in net.members().iter().enumerate().skip(1) {
            let key = Locked::<32>::random();
            if let Some(lane) = net.control_lane(&m.id.sign_pk) {
                let msg = WireMsg::RadioGo {
                    room_id: *room_id,
                    head,
                    grace_secs: grace,
                    hour,
                    pair_key: *key.bytes(),
                    sig: sig.clone(),
                };
                go.push((lane, msg));
            }
            pair_keys.push((i as u8, key));
        }
        // Move ourselves first: if that fails, everyone stays on IP.
        self.enter_radio(room_id, grace, hour, pair_keys)?;
        for (lane, msg) in go {
            let _ = lane.try_send(msg.into());
        }
        Ok(())
    }

    /// Member: the host says the room continues on radio.
    pub fn radio_go(&mut self, room_id: &RoomId, msg: WireMsg) {
        let WireMsg::RadioGo { head, grace_secs: grace, hour, pair_key, sig, .. } = msg else {
            return;
        };
        let pair_key = Zeroizing::new(pair_key);
        let Some(net) = self.node().network(room_id) else { return };
        if net.is_host() {
            return;
        }
        let host_pk = net.host().id.sign_pk;
        if !verify(&host_pk, &radio_go_bytes(room_id, &head, grace, hour), &sig) {
            return;
        }
        let ours = unix_hour(unix_ms());
        let problem = if grace > MAX_RADIO_GRACE_SECS {
            Some("the host wants a grace window too long to be a kill switch".to_string())
        } else if head != net.head() {
            Some("the host's chain doesn't match ours at the radio handover".to_string())
        } else if self.radio.is_none() {
            Some(
                "the host moved the room to radio, and this node has no radio (--radio)"
                    .to_string(),
            )
        } else if self.on_radio() {
            Some(
                "the host moved the room to radio, but this node's radio is busy with another room"
                    .to_string(),
            )
        } else if ours.abs_diff(hour) > 1 {
            // Radio keys change every hour; more skew than that and we'd
            // never hear each other.
            Some(
                "the host moved the room to radio, but our clocks differ by over an hour"
                    .to_string(),
            )
        } else {
            self.enter_radio(
                room_id,
                grace.max(MIN_RADIO_GRACE),
                hour,
                vec![(0, Locked::from_bytes(&pair_key))],
            )
            .err()
            .map(|e| format!("couldn't move to radio: {e}"))
        };
        if let Some(reason) = problem {
            self.change(|n| n.end(room_id, &reason, true));
        }
    }

    fn enter_radio(
        &mut self,
        room_id: &RoomId,
        grace: u64,
        hour: u32,
        pair_keys: Vec<(u8, Locked<32>)>,
    ) -> Result<()> {
        let hw = self.radio.as_ref().ok_or_else(|| anyhow!("no radio"))?;
        let (lora, budget) = (hw.lora, hw.budget);
        self.in_room(room_id, |room| {
            let net = &mut room.net;
            let key = net.key().ok_or_else(|| anyhow!("no room key"))?;
            let setup = Setup {
                room_id: *room_id,
                me: net.me().clone(),
                members: net
                    .members()
                    .iter()
                    .map(|m| Member { name: m.name.clone(), id: m.id })
                    .collect(),
                room_key: Locked::from_bytes(key.as_bytes()),
                epoch: net.epoch(),
                start_hour: hour,
                pair_keys,
                ip_head: net.head(),
                kill_mode: net.config().kill_mode,
                grace_ms: grace * 1000,
                lora,
                budget,
            };
            let radio = Radio::new(setup, unix_ms())?;
            // The radio ratchets its own keys from here; holding the IP room
            // key would undo that forward secrecy, so it goes now.
            let unsent = net.move_to("radio", grace);
            // Radio carries text only: calls and files end here.
            let had_call = room.chat.call.take().is_some();
            room.chat.files.clear();
            room.chat.radio = Some(radio);
            room.system(format!("📻 room moved to radio · text only, up to {MAX_TEXT} bytes a message (more if it compresses) · grace {grace}s"));
            if unsent > 0 {
                room.system(format!(
                    "⚠ {unsent} of your last messages didn't make it before the move; send them again"
                ));
            }
            if had_call {
                room.emit_call();
            }
            room.emit();
            Ok(())
        })
    }

    fn radio_notice(&mut self, news: &str) {
        for id in self.radio_rooms() {
            self.room(&id, |r| r.system(format!("📻 {news}")));
        }
    }

    fn radio_rooms(&self) -> Vec<RoomId> {
        self.rooms().filter(|(_, c)| c.radio.is_some()).map(|(n, _)| n.id()).collect()
    }

    /// A packet came in over the air.
    pub fn on_radio_packet(&mut self, pkt: &[u8]) {
        let now = unix_ms();
        self.each_radio(|r| r.on_packet(pkt, now));
    }

    /// Once a second.
    pub fn radio_tick(&mut self) {
        let now = unix_ms();
        self.each_radio(|r| r.tick(now));
    }

    /// Each room is its own fault domain.
    fn each_radio(&mut self, mut f: impl FnMut(&mut Radio)) {
        for id in self.radio_rooms() {
            let done = contain(|| self.room(&id, |r| r.chat.radio.as_mut().map(&mut f)));
            if done.is_err() {
                self.change(|n| n.fault(&id));
                continue;
            }
            self.pump_radio(&id);
        }
    }

    /// Put due packets on the air and turn radio events into room lines.
    fn pump_radio(&mut self, id: &RoomId) {
        let now = unix_ms();
        let tx = self.radio.as_ref().map(|h| h.tx.clone());
        let dead = self.room(id, |room| {
            let r = room.chat.radio.as_mut()?;
            while let Some(p) = r.poll_transmit(now) {
                if let Some(tx) = &tx {
                    // A full queue is a lost packet; radio is built for those.
                    let _ = tx.try_send(p);
                }
            }
            let mut events = Vec::new();
            while let Some(e) = r.poll_event() {
                events.push(e);
            }
            let mut dead = None;
            for e in events {
                match e {
                    Event::Msg { from, mine, text } => {
                        let mut line = ChatLine::new(from, clean_text(&text));
                        line.mine = mine;
                        room.push(line);
                    }
                    Event::Unconfirmed { from, mine } => {
                        let line = if mine {
                            "⚠ the host hasn't sequenced your message yet; it may not have heard it"
                                .to_string()
                        } else {
                            format!("⚠ the host hasn't sequenced a message from {from}")
                        };
                        room.system(line);
                    }
                    Event::MemberGone { name, id: who, why } => {
                        room.net.drop_member(&who);
                        room.system(format!("{name} dropped ({why})"));
                        room.emit();
                    }
                    Event::Rekeyed { epoch } => {
                        room.system(format!("room key rotated (epoch {epoch})"))
                    }
                    Event::Warning(text) => room.system(format!("⚠ {text}")),
                    Event::Nuked { reason } => dead = Some(reason),
                }
            }
            dead
        });
        if let Some(Some(reason)) = dead {
            self.change(|n| n.end(id, &reason, false));
        }
    }

    /// Room is being destroyed: the host's `NUKE` goes out over the air.
    pub fn radio_farewell(&self, radio: &mut Radio, reason: &str, tell: bool) {
        let now = unix_ms();
        if tell {
            radio.shutdown(reason, now);
        }
        if let Some(hw) = &self.radio {
            while let Some(p) = radio.poll_transmit(now) {
                let _ = hw.tx.try_send(p);
            }
        }
    }
}
