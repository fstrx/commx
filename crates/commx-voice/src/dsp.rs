//! Small audio helpers: resampling, jitter buffering, mixing.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use commx_core::voice::FRAME_SAMPLES;

/// Streaming linear-interpolation resampler. Plenty for speech.
pub struct Resampler {
    /// Input samples consumed per output sample.
    step: f64,
    /// Read position into `[prev] ++ input`.
    t: f64,
    prev: f32,
}

impl Resampler {
    pub fn new(from_hz: u32, to_hz: u32) -> Self {
        Self { step: from_hz as f64 / to_hz as f64, t: 0.0, prev: 0.0 }
    }

    pub fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        if input.is_empty() {
            return;
        }
        if self.step == 1.0 {
            out.extend_from_slice(input);
            return;
        }
        let n = input.len() as f64;
        let at = |i: usize| if i == 0 { self.prev } else { input[i - 1] };
        while self.t < n {
            let i = self.t as usize;
            let f = (self.t - i as f64) as f32;
            out.push(at(i) * (1.0 - f) + at(i + 1) * f);
            self.t += self.step;
        }
        self.t -= n;
        self.prev = *input.last().unwrap();
    }
}

/// What the playout clock should do for one 20 ms slot.
#[derive(Debug, PartialEq)]
pub enum Slot {
    /// Not playing (buffering or idle): output silence.
    Silence,
    Frame(Vec<u8>),
    /// Missing, but this is the frame after it, which carries a spare copy.
    Recover(Vec<u8>),
    /// Missing: let the decoder conceal it.
    Lost,
}

/// Per-sender reorder/jitter buffer. Starts playout once `target` frames are
/// queued, grows `target` after underruns (Tor jitter), shrinks it again when
/// the link has been calm, and skips ahead if it falls too far behind.
///
/// It also absorbs the difference between two sound cards' clocks: a sender
/// who runs fast slowly fills the buffer until one frame is dropped, one who
/// runs slow empties it until one is concealed.
pub struct JitterBuffer {
    frames: BTreeMap<u64, Vec<u8>>,
    next: u64,
    playing: bool,
    pub target: usize,
    misses: usize,
    /// Fewest frames left queued since `calm` was last reset.
    low: usize,
    calm: usize,
    played: u32,
    lost: u32,
}

const MIN_TARGET: usize = 3; // 60 ms
const MAX_TARGET: usize = 25; // 500 ms
const MAX_DEPTH: usize = 50; // 1 s
/// Slots (5 s) without trouble before delay is given back.
const CALM_SLOTS: usize = 250;

impl Default for JitterBuffer {
    fn default() -> Self {
        Self {
            frames: BTreeMap::new(),
            next: 0,
            playing: false,
            target: MIN_TARGET,
            misses: 0,
            low: usize::MAX,
            calm: 0,
            played: 0,
            lost: 0,
        }
    }
}

impl JitterBuffer {
    pub fn push(&mut self, seq: u64, frame: Vec<u8>) {
        if self.playing && seq < self.next {
            return; // too late
        }
        self.frames.insert(seq, frame);
        if self.frames.len() > MAX_DEPTH {
            // Fell behind (e.g. after a stall): jump to near-live.
            if let Some(from) = self.frames.keys().rev().nth(self.target).copied() {
                self.skip_to(from);
            }
        }
    }

    fn skip_to(&mut self, seq: u64) {
        self.frames = self.frames.split_off(&seq);
        self.next = seq;
    }

    /// Queued audio in ms.
    pub fn delay_ms(&self) -> u32 {
        self.frames.len() as u32 * 20
    }

    /// Percent of recent frames that never came in time.
    pub fn loss_pct(&self) -> u32 {
        (self.lost * 100).checked_div(self.played + self.lost).unwrap_or(0)
    }

    fn count(&mut self, lost: bool) {
        if lost {
            self.lost += 1;
        } else {
            self.played += 1;
        }
        // Forget the past slowly: roughly the last 20 s count.
        if self.played + self.lost >= 1000 {
            self.played /= 2;
            self.lost /= 2;
        }
    }

    pub fn pop(&mut self) -> Slot {
        if !self.playing {
            if self.frames.len() < self.target {
                return Slot::Silence;
            }
            self.playing = true;
            self.low = usize::MAX;
            self.calm = 0;
            self.next = self.frames.keys().next().copied().unwrap_or(0);
        }
        // Numbers come from the sender, so the end of the range is reachable.
        let here = self.next;
        self.next = here.saturating_add(1);
        if let Some(f) = self.frames.remove(&here) {
            self.misses = 0;
            self.count(false);
            self.give_back_delay();
            return Slot::Frame(f);
        }
        self.misses += 1;
        self.calm = 0;
        self.low = usize::MAX;
        if self.frames.is_empty() && self.misses > 5 {
            // Sender stopped or link stalled: rebuffer a bit deeper. Those
            // slots weren't lost frames, there just was nothing to play.
            self.playing = false;
            self.lost = self.lost.saturating_sub(5);
            self.target = (self.target + 2).min(MAX_TARGET);
            return Slot::Silence;
        }
        self.count(true);
        match self.frames.get(&self.next) {
            Some(f) => Slot::Recover(f.clone()),
            None => Slot::Lost,
        }
    }

    /// If even the worst moment of the last few seconds left frames to spare,
    /// drop one: 20 ms less delay.
    fn give_back_delay(&mut self) {
        self.low = self.low.min(self.frames.len());
        self.calm += 1;
        if self.calm < CALM_SLOTS {
            return;
        }
        if self.low >= MIN_TARGET {
            self.frames.remove(&self.next);
            self.next = self.next.saturating_add(1);
        }
        self.target = self.target.saturating_sub(1).max(MIN_TARGET);
        self.calm = 0;
        self.low = usize::MAX;
    }
}

/// Adds frames up, turning everything down only while the sum is too loud.
/// Unlike a soft clip, it leaves a single normal voice untouched.
pub struct Mixer {
    gain: f32,
}

const CEILING: f32 = 0.95;
/// How much of the way back to full volume each 20 ms frame goes.
const RELEASE: f32 = 0.1;

impl Default for Mixer {
    fn default() -> Self {
        Self { gain: 1.0 }
    }
}

impl Mixer {
    /// `frames`: samples and their volume (1.0 = as sent).
    pub fn mix(&mut self, frames: &[([i16; FRAME_SAMPLES], f32)]) -> Vec<f32> {
        let mut out = vec![0f32; FRAME_SAMPLES];
        for (f, vol) in frames {
            for (o, s) in out.iter_mut().zip(f.iter()) {
                *o += *s as f32 / 32768.0 * vol;
            }
        }
        self.limit(&mut out);
        out
    }

    pub fn limit(&mut self, out: &mut [f32]) {
        let peak = out.iter().fold(0f32, |m, s| m.max(s.abs()));
        let safe = if peak > CEILING { CEILING / peak } else { 1.0 };
        let start = self.gain;
        let end = if safe < start { safe } else { start + (safe - start) * RELEASE };
        for (i, o) in out.iter_mut().enumerate() {
            // Down within 1 ms, up over the whole frame.
            let ramp = if end < start { 48.0 } else { FRAME_SAMPLES as f32 };
            let t = ((i + 1) as f32 / ramp).min(1.0);
            *o = (*o * (start + (end - start) * t)).clamp(-1.0, 1.0);
        }
        self.gain = end;
    }
}

pub fn rms(pcm: &[f32]) -> f32 {
    let sum: f32 = pcm.iter().map(|s| s * s).sum();
    (sum / pcm.len().max(1) as f32).sqrt()
}

/// Microphone clean-up, one 20 ms frame at a time: turns steady background
/// noise down, brings quiet and loud voices to a similar level, and turns the
/// microphone down while it mostly hears our own speakers.
///
/// That last part is echo *suppression*, not cancellation: it can't separate
/// your voice from the speakers, only notice that the microphone hears
/// nothing louder than them. Headphones are still better.
pub struct MicFilter {
    /// Slow estimate of the background level.
    floor: f32,
    level_gain: f32,
    /// Loudest speaker frames of the last 300 ms.
    far: VecDeque<f32>,
    /// How loud the speakers come back through the microphone.
    coupling: f32,
    last: f32,
}

const FAR_FRAMES: usize = 15;
const WANTED_RMS: f32 = 0.08;

impl Default for MicFilter {
    fn default() -> Self {
        Self {
            floor: 0.003,
            level_gain: 1.0,
            far: VecDeque::from(vec![0.0; FAR_FRAMES]),
            coupling: 0.0,
            last: 1.0,
        }
    }
}

impl MicFilter {
    /// `far`: level of what the speakers are playing now.
    pub fn process(&mut self, pcm: &mut [f32], far: f32) {
        let near = rms(pcm);
        self.far.pop_front();
        self.far.push_back(far);
        let far = self.far.iter().copied().fold(0.0, f32::max);

        // The floor follows quiet frames quickly and loud ones very slowly.
        let k = if near < self.floor { 0.2 } else { 0.002 };
        self.floor = (self.floor + (near - self.floor) * k).clamp(0.0005, 0.02);
        let speech = near > self.floor * 3.0;

        let mut gain = if speech { 1.0 } else { 0.25 };
        if far > 0.01 {
            // Echo is a steady share of what's playing; a voice on top of it
            // is more than that. Learn the share from the quieter moments.
            let share = near / far;
            let k = if share < self.coupling { 0.1 } else { 0.01 };
            self.coupling = (self.coupling + (share - self.coupling) * k).min(4.0);
            if near < far * self.coupling * 2.0 {
                gain = 0.1;
            }
        }
        if speech && gain == 1.0 {
            let want = (WANTED_RMS / near).clamp(0.5, 6.0);
            self.level_gain += (want - self.level_gain) * 0.02;
        }
        let target = gain * self.level_gain;
        let (from, n) = (self.last, pcm.len().max(1) as f32);
        for (i, s) in pcm.iter_mut().enumerate() {
            let g = from + (target - from) * (i as f32 / n);
            *s = (*s * g).clamp(-1.0, 1.0);
        }
        self.last = target;
    }
}

/// Samples between one writer thread and one reader thread, without locks:
/// safe to use from a sound card callback.
pub struct Ring {
    buf: Box<[AtomicU32]>,
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl Ring {
    pub fn new(cap: usize) -> Self {
        Self {
            buf: (0..cap.max(1)).map(|_| AtomicU32::new(0)).collect(),
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    pub fn len(&self) -> usize {
        let tail = self.tail.load(Ordering::Acquire);
        tail.wrapping_sub(self.head.load(Ordering::Acquire))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Writer only. False (and nothing stored) when full.
    pub fn push(&self, s: f32) -> bool {
        let tail = self.tail.load(Ordering::Relaxed);
        if tail.wrapping_sub(self.head.load(Ordering::Acquire)) >= self.buf.len() {
            return false;
        }
        self.buf[tail % self.buf.len()].store(s.to_bits(), Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// Reader only.
    pub fn pop(&self) -> Option<f32> {
        let head = self.head.load(Ordering::Relaxed);
        if head == self.tail.load(Ordering::Acquire) {
            return None;
        }
        let s = f32::from_bits(self.buf[head % self.buf.len()].load(Ordering::Relaxed));
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resampler_ratio() {
        let mut r = Resampler::new(44_100, 48_000);
        let mut out = Vec::new();
        for _ in 0..100 {
            r.process(&[0.5; 441], &mut out);
        }
        assert!((out.len() as i64 - 48_000).abs() <= 2, "{}", out.len());
        assert!(out[100..].iter().all(|s| (s - 0.5).abs() < 1e-6));
    }

    #[test]
    fn jitter_buffer_reorders_conceals_and_rebuffers() {
        let mut jb = JitterBuffer::default();
        jb.push(11, vec![11]);
        assert_eq!(jb.pop(), Slot::Silence, "buffering");
        jb.push(10, vec![10]);
        jb.push(13, vec![13]);
        assert_eq!(jb.pop(), Slot::Frame(vec![10]));
        assert_eq!(jb.pop(), Slot::Frame(vec![11]));
        assert_eq!(jb.pop(), Slot::Recover(vec![13]), "12 missing, 13 has a copy");
        jb.push(12, vec![12]);
        assert_eq!(jb.pop(), Slot::Frame(vec![13]), "12 arrived too late, dropped");
        for _ in 0..6 {
            jb.pop();
        }
        assert_eq!(jb.pop(), Slot::Silence, "underrun → rebuffer");
        assert!(jb.target > MIN_TARGET);
    }

    #[test]
    fn jitter_buffer_skips_ahead_when_flooded() {
        let mut jb = JitterBuffer::default();
        for s in 0..200 {
            jb.push(s, vec![]);
        }
        assert!(jb.frames.len() <= MAX_DEPTH);
        assert!(matches!(jb.pop(), Slot::Frame(_)));
        assert!(jb.next > 150);
    }

    #[test]
    fn jitter_buffer_gives_delay_back_when_calm() {
        let mut jb = JitterBuffer { target: MAX_TARGET, ..Default::default() };
        let mut seq = 0..;
        for _ in 0..MAX_TARGET {
            jb.push(seq.next().unwrap(), vec![1]);
        }
        let mut dropped_sound = 0;
        for _ in 0..CALM_SLOTS * 40 {
            jb.push(seq.next().unwrap(), vec![1]);
            dropped_sound += !matches!(jb.pop(), Slot::Frame(_)) as u32;
        }
        assert_eq!(dropped_sound, 0, "shrinking is inaudible");
        assert_eq!(jb.target, MIN_TARGET);
        assert!(jb.delay_ms() <= 80, "{} ms", jb.delay_ms());
    }

    #[test]
    fn jitter_buffer_follows_a_sender_with_a_fast_clock() {
        let mut jb = JitterBuffer::default();
        let mut seq = 0;
        for slot in 0..200_000u64 {
            jb.push(seq, vec![1]);
            seq += 1;
            if slot % 5000 == 0 {
                jb.push(seq, vec![1]); // 200 ppm fast
                seq += 1;
            }
            jb.pop();
            assert!(jb.delay_ms() <= 160, "{} ms at {slot}", jb.delay_ms());
        }
        assert_eq!(jb.loss_pct(), 0);
    }

    #[test]
    fn jitter_buffer_survives_the_last_sequence_number() {
        let mut jb = JitterBuffer::default();
        for s in [u64::MAX - 2, u64::MAX - 1, u64::MAX] {
            jb.push(s, vec![1]);
        }
        for _ in 0..20 {
            jb.pop();
        }
    }

    #[test]
    fn loss_is_measured() {
        let mut jb = JitterBuffer::default();
        for s in 0..900 {
            if s % 10 != 5 {
                jb.push(s, vec![1]);
            }
            if s > 5 {
                jb.pop();
            }
        }
        assert!((8..=12).contains(&jb.loss_pct()), "{}%", jb.loss_pct());
    }

    #[test]
    fn mixer_leaves_one_voice_alone_and_never_clips() {
        let wave = |amp: f32| -> [i16; FRAME_SAMPLES] {
            std::array::from_fn(|i| ((i as f32 * 0.05).sin() * amp) as i16)
        };
        let mut m = Mixer::default();
        let one = wave(20_000.0);
        let out = m.mix(&[(one, 1.0)]);
        assert!(out.iter().zip(one).all(|(o, s)| (o - s as f32 / 32768.0).abs() < 1e-6));
        let loud = [(wave(32_000.0), 1.0); 4];
        assert!(m.mix(&loud).iter().all(|s| s.abs() <= 1.0));
        assert!(m.mix(&loud).iter().all(|s| s.abs() <= CEILING + 1e-3), "settled");
        for _ in 0..100 {
            m.mix(&[(one, 1.0)]);
        }
        assert!(m.gain > 0.99, "volume comes back");
    }

    fn tone(amp: f32) -> Vec<f32> {
        (0..FRAME_SAMPLES).map(|i| (i as f32 * 0.05).sin() * amp).collect()
    }

    #[test]
    fn mic_filter_turns_echo_down_but_not_a_voice() {
        let run = |f: &mut MicFilter, near: f32, far: f32, frames: usize| {
            let mut level = 0.0;
            for _ in 0..frames {
                let mut pcm = tone(near);
                f.process(&mut pcm, far);
                level = rms(&pcm);
            }
            level
        };
        let mut f = MicFilter::default();
        // Speakers at 0.2 come back at about 0.07 for two seconds.
        let echo = run(&mut f, 0.1, 0.2, 100);
        assert!(echo < 0.02, "echo left at {echo}");
        // Then we talk over it.
        let voice = run(&mut f, 0.5, 0.2, 5);
        assert!(voice > 0.1, "voice cut to {voice}");
    }

    #[test]
    fn mic_filter_evens_out_levels_and_noise() {
        let mut f = MicFilter::default();
        let mut quiet = 0.0;
        for i in 0..1000 {
            // A quiet talker with pauses, over faint noise.
            let mut pcm = tone(if i % 50 < 35 { 0.03 } else { 0.002 });
            f.process(&mut pcm, 0.0);
            if i % 50 == 30 {
                quiet = rms(&pcm);
            }
        }
        assert!(quiet > 0.05, "brought up to {quiet}");
        let mut noise = tone(0.002);
        for _ in 0..50 {
            noise = tone(0.002);
            f.process(&mut noise, 0.0);
        }
        assert!(rms(&noise) < 0.003, "noise not amplified: {}", rms(&noise));
    }

    #[test]
    fn ring_carries_samples_between_threads() {
        let ring = std::sync::Arc::new(Ring::new(64));
        let w = ring.clone();
        let writer = std::thread::spawn(move || {
            for i in 0..20_000 {
                while !w.push(i as f32) {
                    std::thread::yield_now();
                }
            }
        });
        let mut want = 0f32;
        while want < 20_000.0 {
            match ring.pop() {
                Some(s) => {
                    assert_eq!(s, want);
                    want += 1.0;
                }
                None => std::thread::yield_now(),
            }
        }
        writer.join().unwrap();
        assert!(ring.is_empty());
        for i in 0..64 {
            assert!(ring.push(i as f32));
        }
        assert!(!ring.push(0.0), "full");
    }
}
