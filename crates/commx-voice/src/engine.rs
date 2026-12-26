//! Live audio for calls: microphone → Opus → daemon, daemon → jitter buffer →
//! Opus → mixer → speakers.
//!
//! The sound card's callbacks must never wait, so all they do is move samples
//! in and out of two lock-free rings. A thread of ours does the rest: it
//! encodes a frame per 20 ms of microphone input (muted or not, so the stream
//! is constant-rate), and decodes frames as fast as the speakers use them up,
//! so the sound card still sets the pace in both directions.

use anyhow::{anyhow, Context, Result};
use commx_core::voice::{FRAME_SAMPLES, SAMPLE_RATE};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{ErrorKind, FromSample, Sample, SampleFormat, SizedSample, Stream, StreamConfig};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::codec::{Decoder, Encoder};
use crate::dsp::{rms, JitterBuffer, MicFilter, Mixer, Resampler, Ring, Slot};

struct Sender {
    jitter: JitterBuffer,
    decoder: Decoder,
    /// Last time this sender's decoded audio was above the speech threshold.
    last_loud: Option<Instant>,
    last_heard: Instant,
}

/// RMS above this (≈ -34 dBFS) counts as talking. Computed locally from the
/// decoded audio, so the indicator costs nothing on the wire and leaks nothing.
const SPEAKING_RMS: f32 = 0.02;
const SPEAKING_HOLD: Duration = Duration::from_millis(300);
/// A sender silent on the wire this long has left; free their decoder.
const GONE_AFTER: Duration = Duration::from_secs(30);
/// Decoded audio kept ready for the speakers. Covers our thread waking late.
const READY: Duration = Duration::from_millis(40);
const TICK: Duration = Duration::from_millis(5);

/// Which devices to open; `None` means the system default.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct DeviceChoice {
    pub mic: Option<String>,
    pub speaker: Option<String>,
}

/// A device stopped working mid-call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Broken {
    Mic,
    Speaker,
}

/// Short sounds only we hear.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cue {
    Join,
    Leave,
    Mute,
    Unmute,
}

/// How well we receive someone.
#[derive(Clone, PartialEq, Debug)]
pub struct Quality {
    pub name: String,
    pub loss_pct: u32,
    pub delay_ms: u32,
}

fn device_name(d: &cpal::Device) -> String {
    d.description().map(|x| x.name().to_string()).unwrap_or_else(|_| "?".into())
}

/// (microphones, speakers), names as the OS reports them.
pub fn list_devices() -> (Vec<String>, Vec<String>) {
    let host = cpal::default_host();
    let ins =
        host.input_devices().map(|d| d.map(|x| device_name(&x)).collect()).unwrap_or_default();
    let outs =
        host.output_devices().map(|d| d.map(|x| device_name(&x)).collect()).unwrap_or_default();
    (ins, outs)
}

fn pick(
    mut devices: impl Iterator<Item = cpal::Device>,
    want: &Option<String>,
    default: Option<cpal::Device>,
) -> Option<cpal::Device> {
    match want {
        Some(name) => devices.find(|d| device_name(d) == *name),
        None => default,
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Everything after the network and before the sound card.
struct Playback {
    senders: HashMap<String, Sender>,
    volumes: HashMap<String, f32>,
    mixer: Mixer,
    resampler: Resampler,
    cue: VecDeque<f32>,
    /// Level of the last mixed frame, for echo suppression.
    level: f32,
}

impl Playback {
    fn new(rate: u32) -> Self {
        Self {
            senders: HashMap::new(),
            volumes: HashMap::new(),
            mixer: Mixer::default(),
            resampler: Resampler::new(SAMPLE_RATE, rate),
            cue: VecDeque::new(),
            level: 0.0,
        }
    }

    fn push(&mut self, from: &str, seq: u64, opus: Vec<u8>) {
        if !self.senders.contains_key(from) {
            let Ok(decoder) = Decoder::new() else { return };
            let s = Sender {
                jitter: JitterBuffer::default(),
                decoder,
                last_loud: None,
                last_heard: Instant::now(),
            };
            self.senders.insert(from.to_string(), s);
        }
        if let Some(s) = self.senders.get_mut(from) {
            s.last_heard = Instant::now();
            s.jitter.push(seq, opus);
        }
    }

    /// Mix one 20 ms slot from everyone, at the device's rate.
    fn produce(&mut self, out: &mut Vec<f32>) {
        self.senders.retain(|_, s| s.last_heard.elapsed() < GONE_AFTER);
        let mut frames = Vec::with_capacity(self.senders.len());
        for (name, s) in &mut self.senders {
            let pcm = match s.jitter.pop() {
                Slot::Silence => continue,
                Slot::Frame(f) => s.decoder.decode(Some(&f)),
                Slot::Recover(next) => s.decoder.recover(&next),
                Slot::Lost => s.decoder.decode(None),
            };
            let loud: f32 = pcm.iter().map(|x| (*x as f32 / 32768.0).powi(2)).sum();
            if (loud / FRAME_SAMPLES as f32).sqrt() > SPEAKING_RMS {
                s.last_loud = Some(Instant::now());
            }
            frames.push((pcm, self.volumes.get(name).copied().unwrap_or(1.0)));
        }
        let mut mixed = self.mixer.mix(&frames);
        for s in &mut mixed {
            let Some(c) = self.cue.pop_front() else { break };
            *s = (*s + c).clamp(-1.0, 1.0);
        }
        self.level = rms(&mixed);
        self.resampler.process(&mixed, out);
    }

    fn play(&mut self, cue: Cue) {
        let notes: &[f32] = match cue {
            Cue::Join => &[523.0, 784.0],
            Cue::Leave => &[784.0, 523.0],
            Cue::Mute => &[330.0],
            Cue::Unmute => &[494.0],
        };
        const LEN: usize = SAMPLE_RATE as usize / 12;
        for hz in notes {
            self.cue.extend((0..LEN).map(|i| {
                let fade = (i.min(LEN - i) as f32 / 480.0).min(1.0);
                (i as f32 / SAMPLE_RATE as f32 * hz * std::f32::consts::TAU).sin() * 0.08 * fade
            }));
        }
    }
}

/// Microphone samples at 48 kHz mono → clean up → 20 ms Opus frames.
struct Capture {
    resampler: Resampler,
    pending: Vec<f32>,
    filter: MicFilter,
    encoder: Encoder,
}

impl Capture {
    fn feed(&mut self, mono: &[f32], muted: bool, far: f32, mut out: impl FnMut(f32, Vec<u8>)) {
        self.resampler.process(mono, &mut self.pending);
        while self.pending.len() >= FRAME_SAMPLES {
            let level = rms(&self.pending[..FRAME_SAMPLES]);
            self.filter.process(&mut self.pending[..FRAME_SAMPLES], far);
            let pcm: [i16; FRAME_SAMPLES] =
                std::array::from_fn(|i| if muted { 0 } else { (self.pending[i] * 32767.0) as i16 });
            self.pending.drain(..FRAME_SAMPLES);
            if let Ok(pkt) = self.encoder.encode(&pcm) {
                out(level, pkt);
            }
        }
    }
}

/// What our thread and the callbacks share.
struct Shared {
    playback: Mutex<Playback>,
    muted: AtomicBool,
    /// RMS of the latest microphone frame (f32 bits), before muting.
    level: AtomicU32,
    /// Bit 0: microphone, bit 1: speakers.
    broken: AtomicU8,
    stop: AtomicBool,
}

pub struct VoiceEngine {
    _input: Stream,
    _output: Stream,
    shared: Arc<Shared>,
    worker: Option<std::thread::JoinHandle<()>>,
    pub devices: DeviceChoice,
}

impl VoiceEngine {
    /// Open the chosen microphone and speakers. Encoded frames go to `mic`.
    pub fn start(
        mic: mpsc::UnboundedSender<Vec<u8>>,
        muted: bool,
        devices: DeviceChoice,
    ) -> Result<Self> {
        let host = cpal::default_host();
        let input = pick(host.input_devices()?, &devices.mic, host.default_input_device())
            .ok_or_else(|| {
                anyhow!("microphone not found: {}", devices.mic.as_deref().unwrap_or("default"))
            })?;
        let output = pick(host.output_devices()?, &devices.speaker, host.default_output_device())
            .ok_or_else(|| {
            anyhow!("speakers not found: {}", devices.speaker.as_deref().unwrap_or("default"))
        })?;
        let in_cfg = input.default_input_config().context("microphone config")?;
        let out_cfg = output.default_output_config().context("speaker config")?;
        let (in_rate, out_rate) = (in_cfg.sample_rate(), out_cfg.sample_rate());

        let shared = Arc::new(Shared {
            playback: Mutex::new(Playback::new(out_rate)),
            muted: AtomicBool::new(muted),
            level: AtomicU32::new(0),
            broken: AtomicU8::new(0),
            stop: AtomicBool::new(false),
        });
        // Half a second each: only a stuck thread could fill them.
        let heard = Arc::new(Ring::new(in_rate as usize / 2));
        let ready = Arc::new(Ring::new(out_rate as usize / 2));
        let input_stream = open_input(
            &input,
            in_cfg.config(),
            in_cfg.sample_format(),
            heard.clone(),
            shared.clone(),
        )?;
        let output_stream = open_output(
            &output,
            out_cfg.config(),
            out_cfg.sample_format(),
            ready.clone(),
            shared.clone(),
        )?;

        let mut capture = Capture {
            resampler: Resampler::new(in_rate, SAMPLE_RATE),
            pending: Vec::new(),
            filter: MicFilter::default(),
            encoder: Encoder::new()?,
        };
        let want = (READY.as_millis() as usize * out_rate as usize) / 1000;
        let s = shared.clone();
        let worker = std::thread::Builder::new().name("commx-audio".into()).spawn(move || {
            let (mut mono, mut out) = (Vec::new(), Vec::new());
            while !s.stop.load(Ordering::Relaxed) {
                let mut far = 0.0;
                while ready.len() < want {
                    out.clear();
                    let mut p = lock(&s.playback);
                    p.produce(&mut out);
                    far = p.level.max(far);
                    drop(p);
                    if !out.iter().all(|x| ready.push(*x)) {
                        break;
                    }
                }
                far = far.max(lock(&s.playback).level);
                mono.clear();
                mono.extend(std::iter::from_fn(|| heard.pop()));
                capture.feed(&mono, s.muted.load(Ordering::Relaxed), far, |level, pkt| {
                    s.level.store(level.to_bits(), Ordering::Relaxed);
                    let _ = mic.send(pkt);
                });
                std::thread::sleep(TICK);
            }
        })?;
        let engine = Self {
            _input: input_stream,
            _output: output_stream,
            shared,
            worker: Some(worker),
            devices,
        };
        engine
            ._input
            .play()
            .context("start microphone (check OS microphone permission for your terminal)")?;
        engine._output.play().context("start speakers")?;
        Ok(engine)
    }

    /// Microphone level 0..1 (for the meter), measured before muting.
    pub fn mic_level(&self) -> f32 {
        f32::from_bits(self.shared.level.load(Ordering::Relaxed))
    }

    /// A device that stopped working (unplugged, taken away). The engine has
    /// to be started again, with another device if that one was chosen.
    pub fn broken(&self) -> Option<Broken> {
        match self.shared.broken.load(Ordering::Relaxed) {
            0 => None,
            b if b & 1 != 0 => Some(Broken::Mic),
            _ => Some(Broken::Speaker),
        }
    }

    /// Who's audibly talking right now, by sender name.
    pub fn speaking(&self) -> Vec<String> {
        let pb = lock(&self.shared.playback);
        let mut v: Vec<String> = pb
            .senders
            .iter()
            .filter(|(_, s)| s.last_loud.is_some_and(|t| t.elapsed() < SPEAKING_HOLD))
            .map(|(n, _)| n.clone())
            .collect();
        v.sort();
        v
    }

    pub fn quality(&self) -> Vec<Quality> {
        let pb = lock(&self.shared.playback);
        let mut v: Vec<Quality> = pb
            .senders
            .iter()
            .map(|(name, s)| Quality {
                name: name.clone(),
                loss_pct: s.jitter.loss_pct(),
                delay_ms: s.jitter.delay_ms() + READY.as_millis() as u32,
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    /// How loud to play someone: 1.0 is as sent, 0 is silent.
    pub fn set_volume(&self, name: &str, volume: f32) {
        let volume = if volume.is_finite() { volume.clamp(0.0, 4.0) } else { 1.0 };
        lock(&self.shared.playback).volumes.insert(name.to_string(), volume);
    }

    pub fn play(&self, cue: Cue) {
        lock(&self.shared.playback).play(cue);
    }

    pub fn push(&self, from: &str, seq: u64, opus: Vec<u8>) {
        lock(&self.shared.playback).push(from, seq, opus);
    }

    pub fn set_muted(&self, muted: bool) {
        self.shared.muted.store(muted, Ordering::Relaxed);
    }
}

impl Drop for VoiceEngine {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

/// Remember fatal stream errors; glitches and automatic rerouting pass.
fn on_error(shared: Arc<Shared>, bit: u8) -> impl FnMut(cpal::Error) + Send + 'static {
    move |e| match e.kind() {
        ErrorKind::Xrun | ErrorKind::DeviceChanged | ErrorKind::RealtimeDenied => {}
        _ => {
            shared.broken.fetch_or(bit, Ordering::Relaxed);
        }
    }
}

/// Call `$f::<T>` with the sample type `$fmt` stands for.
macro_rules! with_format {
    ($fmt:expr, $what:literal, $f:ident ( $($a:expr),* )) => {
        match $fmt {
            SampleFormat::I8 => $f::<i8>($($a),*),
            SampleFormat::I16 => $f::<i16>($($a),*),
            SampleFormat::I24 => $f::<cpal::I24>($($a),*),
            SampleFormat::I32 => $f::<i32>($($a),*),
            SampleFormat::I64 => $f::<i64>($($a),*),
            SampleFormat::U8 => $f::<u8>($($a),*),
            SampleFormat::U16 => $f::<u16>($($a),*),
            SampleFormat::U24 => $f::<cpal::U24>($($a),*),
            SampleFormat::U32 => $f::<u32>($($a),*),
            SampleFormat::U64 => $f::<u64>($($a),*),
            SampleFormat::F32 => $f::<f32>($($a),*),
            SampleFormat::F64 => $f::<f64>($($a),*),
            other => Err(anyhow!("unsupported {} sample format {other:?}", $what)),
        }
    };
}

fn open_input(
    dev: &cpal::Device,
    cfg: StreamConfig,
    fmt: SampleFormat,
    to: Arc<Ring>,
    shared: Arc<Shared>,
) -> Result<Stream> {
    fn open<T>(dev: &cpal::Device, c: StreamConfig, to: Arc<Ring>, s: Arc<Shared>) -> Result<Stream>
    where
        T: SizedSample,
        f32: FromSample<T>,
    {
        let channels = c.channels.max(1) as usize;
        let data = move |d: &[T], _: &_| {
            for frame in d.chunks_exact(channels) {
                let sum: f32 = frame.iter().map(|x| f32::from_sample(*x)).sum();
                to.push(sum / channels as f32);
            }
        };
        dev.build_input_stream(c, data, on_error(s, 1), None).context("open microphone")
    }
    with_format!(fmt, "microphone", open(dev, cfg, to, shared))
}

fn open_output(
    dev: &cpal::Device,
    cfg: StreamConfig,
    fmt: SampleFormat,
    from: Arc<Ring>,
    shared: Arc<Shared>,
) -> Result<Stream> {
    fn open<T>(dev: &cpal::Device, c: StreamConfig, r: Arc<Ring>, s: Arc<Shared>) -> Result<Stream>
    where
        T: SizedSample + FromSample<f32>,
    {
        let channels = c.channels.max(1) as usize;
        let data = move |d: &mut [T], _: &_| {
            for frame in d.chunks_mut(channels) {
                frame.fill(T::from_sample(r.pop().unwrap_or(0.0)));
            }
        };
        dev.build_output_stream(c, data, on_error(s, 2), None).context("open speakers")
    }
    with_format!(fmt, "speaker", open(dev, cfg, from, shared))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(seq: u64) -> [i16; FRAME_SAMPLES] {
        std::array::from_fn(|n| {
            let t = (seq as usize * FRAME_SAMPLES + n) as f32 / SAMPLE_RATE as f32;
            ((t * 300.0 * std::f32::consts::TAU).sin() * 9000.0) as i16
        })
    }

    /// Encoded frames → jitter buffer → decode → speaking detection → mix →
    /// resample.
    #[test]
    fn playback_pipeline_mixes_and_detects_speech() {
        let mut pb = Playback::new(44_100);
        let (mut enc, mut enc2) = (Encoder::new().unwrap(), Encoder::new().unwrap());
        for seq in 0..25u64 {
            pb.push("talker", seq, enc.encode(&tone(seq)).unwrap());
            pb.push("quiet", seq, enc2.encode(&[0; FRAME_SAMPLES]).unwrap());
        }
        let mut out = Vec::new();
        for _ in 0..20 {
            pb.produce(&mut out);
        }
        // 20 frames of 20 ms at 44.1 kHz
        assert!((out.len() as i64 - 17_640).abs() < 10, "{}", out.len());
        assert!(out.iter().map(|s| s.abs()).fold(0.0, f32::max) > 0.1, "audio came out");
        assert!(pb.level > 0.05, "echo suppression knows the speakers are on");
        assert!(pb.senders["talker"].last_loud.is_some(), "talker detected");
        assert!(pb.senders["quiet"].last_loud.is_none(), "silence not flagged as speech");
    }

    #[test]
    fn someone_turned_down_to_zero_is_silent_and_cues_are_not() {
        let mut pb = Playback::new(SAMPLE_RATE);
        pb.volumes.insert("talker".into(), 0.0);
        let mut enc = Encoder::new().unwrap();
        for seq in 0..10u64 {
            pb.push("talker", seq, enc.encode(&tone(seq)).unwrap());
        }
        let mut out = Vec::new();
        for _ in 0..8 {
            pb.produce(&mut out);
        }
        assert!(out.iter().all(|s| *s == 0.0));
        pb.play(Cue::Join);
        out.clear();
        pb.produce(&mut out);
        assert!(rms(&out) > 0.01);
    }

    #[test]
    fn microphone_frames_keep_coming_while_muted() {
        let mut cap = Capture {
            resampler: Resampler::new(44_100, SAMPLE_RATE),
            pending: Vec::new(),
            filter: MicFilter::default(),
            encoder: Encoder::new().unwrap(),
        };
        let mic: Vec<f32> = (0..44_100).map(|i| (i as f32 * 0.04).sin() * 0.3).collect();
        for muted in [false, true] {
            let (mut n, mut sizes) = (0, std::collections::BTreeSet::new());
            for part in mic.chunks(441) {
                cap.feed(part, muted, 0.0, |level, pkt| {
                    assert!(level > 0.1, "the meter works while muted");
                    n += 1;
                    sizes.insert(pkt.len());
                });
            }
            assert!((49..=51).contains(&n), "{n} frames in a second");
            assert_eq!(sizes.len(), 1, "muting doesn't show in sizes");
        }
    }
}
