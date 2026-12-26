//! The radio profile on a simulated shared channel: lossy, broadcast, with
//! optional hidden nodes, and a clock we control.

use std::sync::Arc;

use commx_core::identity::Identity;
use commx_core::room::KillMode;
use commx_core::secmem::Locked;
use commx_radio::packet::{unix_hour, EpochChain, Header, Kind};
use commx_radio::{Event, LoRa, Member, Radio, Setup, MAX_TEXT};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const T0: u64 = 1_800_000_000_000;
const MIN: u64 = 60_000;

struct Node {
    r: Radio,
    alive: bool,
    got: Vec<(String, String)>,
    unconfirmed: usize,
    gone: Vec<String>,
    nuked: Option<String>,
    warned: Vec<String>,
    sent: Vec<(u64, f64)>,
}

struct Air {
    nodes: Vec<Node>,
    /// hears[a][b]: b receives what a transmits.
    hears: Vec<Vec<bool>>,
    loss: f64,
    rng: StdRng,
    now: u64,
    lora: LoRa,
    /// Raw packets each node transmitted, for replay tests.
    log: Vec<(usize, Vec<u8>)>,
    /// Per-node clock error, in ms.
    skew: Vec<i64>,
}

struct Opts {
    n: usize,
    loss: f64,
    kill: KillMode,
    grace: u64,
    budget: f64,
    lora: LoRa,
    seed: u64,
    /// Per-node clock error, in ms.
    skew: Vec<i64>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            n: 3,
            loss: 0.0,
            kill: KillMode::HostOnly,
            grace: 20 * MIN,
            budget: 1.0,
            lora: LoRa::default(),
            seed: 7,
            skew: vec![],
        }
    }
}

fn names(n: usize) -> Vec<String> {
    ["host", "ana", "bo", "cy", "di", "ed"].iter().take(n).map(|s| s.to_string()).collect()
}

fn setups(o: &Opts, ids: &[Arc<Identity>]) -> Vec<Setup> {
    let key = Locked::<32>::random();
    let members: Vec<Member> =
        ids.iter().map(|i| Member { name: i.name.clone(), id: i.public() }).collect();
    // What the host hands out over IP at handover: one key per member.
    let pairs: Vec<(u8, Locked<32>)> =
        (1..ids.len() as u8).map(|i| (i, Locked::random())).collect();
    ids.iter()
        .enumerate()
        .map(|(i, me)| Setup {
            pair_keys: if i == 0 {
                pairs.clone()
            } else {
                pairs
                    .iter()
                    .filter(|(j, _)| *j as usize == i)
                    .map(|(_, k)| (0, k.clone()))
                    .collect()
            },
            room_id: [5; 16],
            me: me.clone(),
            members: members.clone(),
            room_key: key.clone(),
            epoch: 3,
            start_hour: (T0 / 3_600_000) as u32,
            ip_head: [9; 32],
            kill_mode: o.kill,
            grace_ms: o.grace,
            lora: o.lora,
            budget: o.budget,
        })
        .collect()
}

impl Air {
    fn new(o: Opts) -> Self {
        let ids: Vec<Arc<Identity>> =
            names(o.n).into_iter().map(|n| Arc::new(Identity::generate(n))).collect();
        Self::from_setups(&o, setups(&o, &ids))
    }

    fn from_setups(o: &Opts, s: Vec<Setup>) -> Self {
        let n = s.len();
        let nodes = s
            .into_iter()
            .enumerate()
            .map(|(i, s)| Node {
                r: {
                    let t = (T0 as i64 + o.skew.get(i).copied().unwrap_or(0)) as u64;
                    let mut r = Radio::new(s, t).unwrap();
                    r.reseed(o.seed * 1000 + i as u64);
                    r
                },
                alive: true,
                got: vec![],
                unconfirmed: 0,
                gone: vec![],
                nuked: None,
                warned: vec![],
                sent: vec![],
            })
            .collect();
        Air {
            nodes,
            hears: vec![vec![true; n]; n],
            loss: o.loss,
            rng: StdRng::seed_from_u64(o.seed),
            now: T0,
            lora: o.lora,
            log: vec![],
            skew: (0..n).map(|i| o.skew.get(i).copied().unwrap_or(0)).collect(),
        }
    }

    fn deliver(&mut self, from: usize, pkt: &[u8]) {
        for j in 0..self.nodes.len() {
            if j == from || !self.nodes[j].alive || !self.hears[from][j] {
                continue;
            }
            if self.loss > 0.0 && self.rng.gen::<f64>() < self.loss {
                continue;
            }
            let t = self.clock(j);
            self.nodes[j].r.on_packet(pkt, t);
        }
    }

    fn clock(&self, i: usize) -> u64 {
        (self.now as i64 + self.skew[i]) as u64
    }

    fn step(&mut self, dt: u64) {
        self.now += dt;
        let mut out = vec![];
        let clocks: Vec<u64> = (0..self.nodes.len()).map(|i| self.clock(i)).collect();
        for (i, n) in self.nodes.iter_mut().enumerate() {
            if !n.alive {
                continue;
            }
            let now = clocks[i];
            n.r.tick(now);
            while let Some(p) = n.r.poll_transmit(now) {
                n.sent.push((now, self.lora.airtime_ms(p.len())));
                out.push((i, p));
            }
        }
        for (i, p) in &out {
            self.deliver(*i, p);
        }
        self.log.extend(out);
        for n in &mut self.nodes {
            while let Some(ev) = n.r.poll_event() {
                match ev {
                    Event::Msg { from, text, .. } => n.got.push((from, text.to_string())),
                    Event::Unconfirmed { .. } => n.unconfirmed += 1,
                    Event::MemberGone { name, .. } => n.gone.push(name),
                    Event::Rekeyed { .. } => {}
                    Event::Warning(w) => n.warned.push(w),
                    Event::Nuked { reason } => n.nuked = Some(reason),
                }
            }
        }
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.step(500);
        }
    }

    fn say(&mut self, i: usize, text: &str) {
        if let Some(why) = &self.nodes[i].nuked {
            panic!("node {i} is dead: {why} (t+{} min)", (self.now - T0) / MIN);
        }
        self.nodes[i].r.send_text(text).unwrap();
    }

    fn texts(&self, i: usize) -> Vec<String> {
        let mut v: Vec<String> =
            self.nodes[i].got.iter().map(|(f, t)| format!("{f}: {t}")).collect();
        v.sort();
        v
    }

    fn assert_alive(&self) {
        for (i, n) in self.nodes.iter().enumerate() {
            assert!(n.nuked.is_none(), "node {i} died: {:?}", n.nuked);
        }
    }
}

#[test]
fn everyone_hears_and_the_host_sequences() {
    let mut air = Air::new(Opts::default());
    air.say(0, "hi from the host");
    air.say(1, "hi from ana");
    air.say(2, "hi from bo");
    air.run(2 * MIN);
    air.assert_alive();
    let want = vec!["ana: hi from ana", "bo: hi from bo", "host: hi from the host"];
    for i in 0..3 {
        assert_eq!(air.texts(i), want, "node {i}");
        assert_eq!(air.nodes[i].r.seq(), 3, "node {i} chain");
        assert_eq!(air.nodes[i].unconfirmed, 0);
    }
}

#[test]
fn lossy_air_is_repaired_not_fatal() {
    // Deterministic: the channel and every node's jitter are seeded.
    for seed in 1..=40 {
        lossy_run(seed);
    }
}

fn lossy_run(seed: u64) {
    let mut air = Air::new(Opts { n: 4, loss: 0.2, seed, ..Opts::default() });
    let mut want = vec![];
    for k in 0..12 {
        let who = k % 4;
        let text = format!("message {k}");
        air.say(who, &text);
        want.push(format!("{}: {text}", names(4)[who]));
        air.run(MIN);
    }
    air.run(25 * MIN);
    air.assert_alive();
    want.sort();
    for i in 0..4 {
        assert_eq!(air.texts(i), want, "seed {seed} node {i}");
        assert_eq!(
            air.nodes[i].r.seq(),
            12,
            "seed {seed} node {i} chain {}",
            air.nodes[i].r.debug_state()
        );
    }
}

#[test]
fn hidden_members_hear_each_other_through_repair() {
    let mut air = Air::new(Opts::default());
    // ana and bo are out of each other's range; both reach the host.
    air.hears[1][2] = false;
    air.hears[2][1] = false;
    air.say(1, "from ana");
    air.say(2, "from bo");
    air.run(5 * MIN);
    air.assert_alive();
    for i in 0..3 {
        assert_eq!(air.texts(i), vec!["ana: from ana", "bo: from bo"], "node {i}");
    }
}

#[test]
fn host_silence_nukes_members_after_the_grace_window() {
    let mut air = Air::new(Opts { grace: 8 * MIN, ..Opts::default() });
    air.run(MIN);
    air.nodes[0].alive = false;
    air.run(7 * MIN);
    assert!(air.nodes[1].nuked.is_none(), "inside the grace window");
    air.run(2 * MIN);
    assert_eq!(air.nodes[1].nuked.as_deref(), Some("host went silent"));
    assert_eq!(air.nodes[2].nuked.as_deref(), Some("host went silent"));
}

#[test]
fn replayed_host_packets_dont_keep_a_dead_host_alive() {
    let mut air = Air::new(Opts { grace: 8 * MIN, ..Opts::default() });
    air.run(6 * MIN);
    let host_pkts: Vec<Vec<u8>> =
        air.log.iter().filter(|(i, _)| *i == 0).map(|(_, p)| p.clone()).collect();
    assert!(!host_pkts.is_empty());
    air.nodes[0].alive = false;
    for _ in 0..30 {
        air.run(MIN / 2);
        for p in &host_pkts {
            air.deliver(0, p);
        }
    }
    assert_eq!(air.nodes[1].nuked.as_deref(), Some("host went silent"));
}

#[test]
fn host_only_room_drops_a_silent_member_and_rekeys() {
    let mut air = Air::new(Opts { n: 4, grace: 8 * MIN, ..Opts::default() });
    air.say(3, "before I go");
    air.run(MIN);
    air.nodes[3].alive = false;
    air.run(10 * MIN);
    air.assert_alive();
    for (i, n) in air.nodes.iter().take(3).enumerate() {
        assert_eq!(n.gone, vec!["cy"], "node {i}");
        assert_eq!(n.r.epoch(), 4, "node {i} re-keyed");
    }
    // cy wakes up holding only the old key: it hears nothing new.
    air.nodes[3].alive = true;
    air.say(1, "after cy left");
    air.run(2 * MIN);
    assert!(air.texts(2).contains(&"ana: after cy left".to_string()));
    assert!(!air.texts(3).contains(&"ana: after cy left".to_string()));
}

#[test]
fn member_that_misses_the_rekey_catches_up() {
    let mut air = Air::new(Opts { n: 4, grace: 8 * MIN, ..Opts::default() });
    air.run(MIN);
    air.nodes[3].alive = false;
    air.run(6 * MIN);
    // bo is out of range while the host re-keys.
    air.hears[0][2] = false;
    while air.nodes[0].r.epoch() == 3 {
        air.step(500);
        assert!(air.now < T0 + 12 * MIN, "host never re-keyed");
    }
    assert_eq!(air.nodes[2].r.epoch(), 3, "bo missed the REKEY");
    air.hears[0][2] = true;
    air.run(4 * MIN);
    air.assert_alive();
    assert_eq!(air.nodes[2].r.epoch(), 4, "bo's next beat made the host resend it");
    air.say(0, "everyone still here?");
    air.run(2 * MIN);
    assert!(air.texts(2).contains(&"host: everyone still here?".to_string()));
}

#[test]
fn any_member_room_dies_when_a_member_goes_silent() {
    let mut air = Air::new(Opts { kill: KillMode::AnyMember, grace: 8 * MIN, ..Opts::default() });
    air.run(MIN);
    air.nodes[2].alive = false;
    air.run(9 * MIN);
    assert_eq!(air.nodes[0].nuked.as_deref(), Some("bo went silent"));
    assert_eq!(air.nodes[1].nuked.as_deref(), Some("host nuked the room"));
}

#[test]
fn manual_nuke_reaches_members() {
    let mut air = Air::new(Opts::default());
    air.run(MIN);
    air.nodes[0].r.shutdown("host nuked the room", air.now);
    air.run(MIN);
    for (i, n) in air.nodes.iter().enumerate().skip(1) {
        assert_eq!(n.nuked.as_deref(), Some("host nuked the room"), "node {i}");
    }
}

#[test]
fn equivocating_host_is_caught_by_members() {
    // One host identity runs two radios that tell ana and bo different stories.
    let o = Opts::default();
    let ids: Vec<Arc<Identity>> =
        names(3).into_iter().map(|n| Arc::new(Identity::generate(n))).collect();
    let mut s = setups(&o, &ids);
    let evil_twin = Setup {
        room_id: s[0].room_id,
        me: s[0].me.clone(),
        members: s[0].members.clone(),
        room_key: s[0].room_key.clone(),
        epoch: s[0].epoch,
        start_hour: s[0].start_hour,
        ip_head: s[0].ip_head,
        pair_keys: s[0].pair_keys.clone(),
        kill_mode: s[0].kill_mode,
        grace_ms: s[0].grace_ms,
        lora: s[0].lora,
        budget: s[0].budget,
    };
    s.push(evil_twin);
    let mut air = Air::from_setups(&o, s);
    // Node 0 talks only to ana, node 3 (same host) only to bo.
    for (a, b) in [(0, 2), (2, 0), (3, 1), (1, 3), (0, 3), (3, 0)] {
        air.hears[a][b] = false;
    }
    air.say(0, "ana's version");
    air.say(3, "bo's version");
    air.run(2 * MIN);
    // Each sees a consistent chain of length 1 so far...
    assert_eq!(air.nodes[1].r.seq(), 1);
    assert_eq!(air.nodes[2].r.seq(), 1);
    // ...until they compare notes.
    air.say(1, "what did the host say?");
    air.run(MIN);
    let bo = air.nodes[2].nuked.clone().unwrap_or_default();
    assert!(bo.contains("different histories"), "bo: {bo:?}");
}

#[test]
fn airtime_budget_is_respected() {
    // SF12 at 1%: about four full packets an hour.
    let lora = LoRa { sf: 12, ..LoRa::default() };
    let mut air = Air::new(Opts { n: 2, budget: 0.01, lora, grace: 60 * MIN, ..Opts::default() });
    let long = "x".repeat(MAX_TEXT);
    for _ in 0..8 {
        air.say(1, &long);
    }
    assert!(air.nodes[1].r.send_text("one too many").is_err(), "queue is bounded");
    air.run(30 * MIN);
    let used: f64 = air.nodes[1].sent.iter().map(|(_, ms)| ms).sum();
    assert!(used <= 36_000.0, "{used} ms of airtime in under an hour");
    assert!(air.nodes[1].r.queued() > 0, "the rest wait for airtime");
    assert!(!air.texts(0).is_empty(), "but some got through");
}

#[test]
fn text_limits() {
    let mut air = Air::new(Opts::default());
    assert!(air.nodes[1].r.send_text(&"é".repeat(MAX_TEXT / 2)).is_ok());
    assert!(air.nodes[1].r.send_text(&"x".repeat(MAX_TEXT + 1)).is_err());
    assert!(air.nodes[1].r.send_text("  ").is_err());
    air.run(MIN);
    assert_eq!(air.texts(2), vec![format!("ana: {}", "é".repeat(MAX_TEXT / 2))]);
}

#[test]
fn packets_from_other_rooms_are_ignored() {
    let mut a = Air::new(Opts::default());
    let mut b = Air::new(Opts { seed: 99, ..Opts::default() });
    a.say(1, "room a");
    a.run(MIN);
    for (_, p) in a.log.clone() {
        b.nodes[1].r.on_packet(&p, a.now);
    }
    b.run(MIN);
    b.assert_alive();
    assert!(b.texts(1).is_empty());
}

#[test]
fn every_packet_is_one_of_four_sizes() {
    let mut air = Air::new(Opts { n: 4, grace: 8 * MIN, loss: 0.1, ..Opts::default() });
    for (i, t) in ["a", "a slightly longer message", &"x".repeat(70), &"y".repeat(MAX_TEXT)]
        .iter()
        .enumerate()
    {
        air.say(i % 4, t);
    }
    air.run(2 * MIN);
    air.nodes[3].alive = false; // forces REMOVE + REKEY
    air.run(10 * MIN);
    air.nodes[0].r.shutdown("done", air.now); // and a NUKE
    air.run(MIN);
    let mut seen = std::collections::BTreeSet::new();
    for (_, p) in &air.log {
        assert!(commx_radio::packet::SIZES.contains(&p.len()), "odd size {}", p.len());
        seen.insert(p.len());
    }
    assert!(seen.len() >= 3, "{seen:?}");
}

#[test]
fn rooms_ride_through_hour_boundaries_and_clock_skew() {
    // ana's clock runs 25 minutes fast, bo's 20 slow.
    let skew = vec![0, 25 * MIN as i64, -(20 * MIN as i64)];
    let mut air = Air::new(Opts { grace: 20 * MIN, skew, ..Opts::default() });
    for k in 0..8 {
        air.say(k % 3, &format!("hour {k}"));
        air.run(30 * MIN);
    }
    air.assert_alive();
    for i in 0..3 {
        assert_eq!(air.texts(i).len(), 8, "node {i}: {:?}", air.texts(i));
        assert_eq!(air.nodes[i].r.seq(), 8);
    }
}

#[test]
fn recorded_traffic_is_unreadable_hours_later() {
    // A stolen node's keys don't open old traffic: hour keys are ratcheted
    // forward and erased.
    let mut air = Air::new(Opts::default());
    // ana says something nobody hears, so no one keeps the plaintext.
    air.hears[1].fill(false);
    air.say(1, "said into the void");
    air.run(MIN);
    let (_, secret) = air.log.iter().find(|(i, _)| *i == 1).cloned().unwrap();
    air.run(15 * MIN);
    air.hears[1].fill(true);
    air.run(3 * 60 * MIN);
    air.assert_alive();
    let before = air.texts(2).len();
    air.nodes[2].r.on_packet(&secret, air.now);
    air.step(500);
    assert_eq!(air.texts(2).len(), before, "bo opened a three-hour-old packet");
    assert!(!air.texts(2).iter().any(|t| t.contains("void")));
}

#[test]
fn recorded_traffic_is_readable_within_the_hour() {
    // The control for the test above: same packet, fed back promptly.
    let mut air = Air::new(Opts::default());
    air.hears[1].fill(false);
    air.say(1, "said into the void");
    air.run(MIN);
    let (_, secret) = air.log.iter().find(|(i, _)| *i == 1).cloned().unwrap();
    air.nodes[2].r.on_packet(&secret, air.now);
    air.step(500);
    assert!(air.texts(2).iter().any(|t| t.contains("void")));
}

/// A room of `n`, plus what an insider needs to forge packets in it.
fn with_insider(o: &Opts) -> (Air, EpochChain) {
    let ids: Vec<Arc<Identity>> =
        names(o.n).into_iter().map(|n| Arc::new(Identity::generate(n))).collect();
    let s = setups(o, &ids);
    let chain = EpochChain::from_room_key(s[0].epoch, s[0].start_hour, s[0].room_key.bytes());
    (Air::from_setups(o, s), chain)
}

fn hdr(kind: Kind, sender: u8, seen_seq: u16) -> Header {
    Header { kind, sender, ctr: 900_000, epoch: 3, seen_seq, seen_head: [0; 4] }
}

#[test]
fn forged_packets_are_noise() {
    for n in [3, 4] {
        let o = Opts { n, grace: 8 * MIN, ..Opts::default() };
        let (mut air, mut keys) = with_insider(&o);
        air.run(MIN);
        if n == 4 {
            // cy is removed, and still has the previous key.
            air.nodes[3].alive = false;
            air.run(10 * MIN);
            assert_eq!(air.nodes[0].r.epoch(), 4);
        }
        keys.advance_to(unix_hour(air.now));
        let kinds = [Kind::Msg, Kind::Order, Kind::Remove, Kind::Rekey, Kind::Nuke, Kind::Repair];
        for (i, kind) in kinds.into_iter().enumerate() {
            for sender in [0, 1, 2] {
                for body in [&[][..], &[0; 100], &[1; 100], &[255; 150]] {
                    let h = Header { ctr: 900_000 + i as u32, ..hdr(kind, sender, 0) };
                    let pkt = keys.current().seal(&h, body);
                    let t = air.now;
                    for node in &mut air.nodes[..3] {
                        node.r.on_packet(&pkt, t);
                    }
                }
            }
        }
        air.say(1, "still here");
        air.run(3 * MIN);
        air.assert_alive();
        for i in 0..3 {
            assert!(air.texts(i).contains(&"ana: still here".to_string()), "n={n} node {i}");
            assert_eq!(air.nodes[i].warned.len(), 1, "said once: {:?}", air.nodes[i].warned);
        }
    }
}

#[test]
fn a_false_position_costs_a_few_repairs_not_the_room() {
    let (mut air, mut keys) = with_insider(&Opts::default());
    air.run(MIN);
    let before = air.log.len();
    let mut quiet = Air::new(Opts::default());
    quiet.run(MIN);
    let quiet_before = quiet.log.len();
    for _ in 0..100 {
        keys.advance_to(unix_hour(air.now));
        let pkt = keys.current().seal(&hdr(Kind::Beat, 1, 30_000), &[0; 8]);
        let t = air.now;
        air.nodes[2].r.on_packet(&pkt, t);
        air.run(MIN);
        quiet.run(MIN);
    }
    air.assert_alive();
    let (sent, usual) = (air.log.len() - before, quiet.log.len() - quiet_before);
    assert!(sent <= usual + 80, "{sent} packets, {usual} without the forgery");
}

#[test]
fn a_message_sealed_again_is_still_the_same_message() {
    // An insider re-seals ana's message under the next hour's key and gets it
    // to bo first. That used to give it another name, and end the room.
    let (mut air, mut keys) = with_insider(&Opts::default());
    air.hears[1][2] = false;
    air.say(1, "hello");
    air.step(500);
    let pkt = air.log.iter().find(|(i, _)| *i == 1).unwrap().1.clone();
    keys.advance_to(unix_hour(air.now));
    let (h, body) = keys.find(&pkt[..4]).unwrap().open(&pkt).unwrap();
    let mut later = EpochChain::start(3, keys.chain_key().0, keys.chain_key().1);
    later.advance_to(keys.hour() + 1);
    let again = later.current().seal(&h, &body);
    assert_ne!(again, pkt);
    let t = air.now;
    air.nodes[2].r.on_packet(&again, t);
    air.run(3 * MIN);
    air.assert_alive();
    for i in 0..3 {
        assert_eq!(air.texts(i), ["ana: hello"]);
        assert_eq!(air.nodes[i].unconfirmed, 0);
    }
}

#[test]
fn long_texts_fit_when_they_compress() {
    let mut air = Air::new(Opts::default());
    let text = "we are going to wait at the water until you come back, then head home. ".repeat(3);
    let text = text.trim();
    assert!(text.len() > MAX_TEXT);
    air.say(1, text);
    air.run(2 * MIN);
    assert_eq!(air.texts(2), vec![format!("ana: {text}")]);
}

/// Whatever people do in whatever weather, everyone who stays ends up with the
/// same room and the same messages, and nobody accuses anybody.
#[test]
fn random_rooms_converge() {
    for seed in 0..12 {
        let mut rng = StdRng::seed_from_u64(1000 + seed);
        let n = rng.gen_range(3..6);
        let loss = rng.gen_range(0.0..0.2);
        let o = Opts { n, loss, seed, grace: 20 * MIN, budget: 0.1, ..Opts::default() };
        let mut air = Air::new(o);
        let leaver = rng.gen_bool(0.5).then_some(n - 1);
        for i in 0..rng.gen_range(5..15) {
            if i == 3 {
                if let Some(l) = leaver {
                    air.nodes[l].alive = false;
                }
            }
            let who = rng.gen_range(0..n);
            if Some(who) != leaver {
                air.say(who, &format!("note {i}"));
            }
            air.run(rng.gen_range(MIN / 2..4 * MIN));
        }
        air.run(60 * MIN);
        let stay: Vec<usize> = (0..n).filter(|i| Some(*i) != leaver).collect();
        let sorted = |i: usize| {
            let mut t = air.texts(i);
            t.sort();
            t
        };
        for &i in &stay {
            assert_eq!(air.nodes[i].nuked, None, "seed {seed}, node {i}");
            assert_eq!(sorted(i), sorted(0), "seed {seed}, node {i}");
            assert!(air.nodes[i].warned.is_empty(), "seed {seed}: {:?}", air.nodes[i].warned);
            assert_eq!(air.nodes[i].r.epoch(), air.nodes[0].r.epoch());
        }
    }
}
