//! An RNode on a USB serial port: set it up, check that it did what we asked,
//! carry packets, and come back when it's unplugged and plugged in again.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, error::TryRecvError};

use crate::airtime::LoRa;
use crate::kiss::*;
use crate::link::Link;
use crate::packet::MTU;

/// A serial port. `read` waits up to `wait` and returns 0 if nothing came; a
/// port that's gone is an error.
pub trait Port: Send {
    fn read(&mut self, buf: &mut [u8], wait: Duration) -> std::io::Result<usize>;
    fn write(&mut self, data: &[u8]) -> std::io::Result<()>;
}

const POLL: Duration = Duration::from_millis(20);
/// Some boards restart when the port opens and need a moment.
const TRIES: u32 = 4;
const REPLY_WAIT: Duration = Duration::from_millis(1500);
const REOPEN_EVERY: Duration = Duration::from_secs(2);

/// Configure the device and compare what it reports with what we asked for.
fn configure(port: &mut dyn Port, cfg: &RnodeConfig) -> Result<()> {
    let mut d = Deframer::default();
    let mut said: HashMap<u8, Vec<u8>> = HashMap::new();
    for _ in 0..TRIES {
        port.write(&rnode_setup(cfg)).context("configure RNode")?;
        let until = Instant::now() + REPLY_WAIT;
        while Instant::now() < until && !said.contains_key(&CMD_RADIO_STATE) {
            let mut buf = [0; 256];
            let n = port.read(&mut buf, POLL).context("read from RNode")?;
            said.extend(buf[..n].iter().filter_map(|b| d.push(*b)));
        }
        if said.contains_key(&CMD_RADIO_STATE) {
            break;
        }
    }
    if said.get(&CMD_DETECT).is_none_or(|d| d[..] != [DETECT_RESP]) {
        bail!("no RNode answered there: wrong port, or no RNode firmware on it");
    }
    if let Some(e) = said.get(&CMD_ERROR) {
        bail!("the RNode reports {}", error_name(e));
    }
    let be32 = |cmd| {
        let v: Option<[u8; 4]> = said.get(&cmd).and_then(|d| d[..].try_into().ok());
        v.map(u32::from_be_bytes)
    };
    let byte = |cmd| said.get(&cmd).and_then(|d| d.first()).copied();
    // Radios tune in steps, so the frequency may be off by a few Hz.
    if be32(CMD_FREQUENCY).is_none_or(|f| f.abs_diff(cfg.freq_hz) > 100) {
        bail!("the RNode didn't accept {} Hz (wrong band for this board?)", cfg.freq_hz);
    }
    for (what, ok) in [
        ("bandwidth", be32(CMD_BANDWIDTH) == Some(cfg.bw_hz)),
        ("transmit power", byte(CMD_TXPOWER) == Some(cfg.txp_dbm)),
        ("spreading factor", byte(CMD_SF) == Some(cfg.sf)),
        ("coding rate", byte(CMD_CR) == Some(cfg.cr)),
    ] {
        if !ok {
            bail!("the RNode didn't accept the {what} setting");
        }
    }
    if byte(CMD_RADIO_STATE) != Some(RADIO_STATE_ON) {
        bail!("the RNode's radio didn't turn on");
    }
    Ok(())
}

fn error_name(code: &[u8]) -> String {
    match code.first() {
        Some(1) => "that its radio won't start (hardware error)".into(),
        Some(2) => "a failed transmission".into(),
        Some(c) => format!("error {c:#04x}"),
        None => "an error".into(),
    }
}

type Opener = Box<dyn Fn() -> Result<Box<dyn Port>> + Send>;

/// Open and check the device now, then keep it going from a thread.
pub fn start(open: Opener, cfg: RnodeConfig, lora: LoRa) -> Result<Link> {
    let mut port = open()?;
    configure(&mut *port, &cfg)?;
    let (tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (in_tx, rx) = mpsc::channel::<Vec<u8>>(256);
    let (note, notices) = mpsc::channel::<String>(16);
    std::thread::Builder::new().name("commx-rnode".into()).spawn(move || loop {
        let why = match carry(&mut *port, &lora, &mut out_rx, &in_tx, &note) {
            Ok(()) => return,
            Err(e) => e,
        };
        let _ = note.try_send(format!("the radio is gone ({why}); waiting for it to come back"));
        port = loop {
            std::thread::sleep(REOPEN_EVERY);
            // Old packets are worthless by the time it's back.
            loop {
                match out_rx.try_recv() {
                    Ok(_) => {}
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
            let Ok(mut p) = open() else { continue };
            if configure(&mut *p, &cfg).is_ok() {
                break p;
            }
        };
        let _ = note.try_send("the radio is back".into());
    })?;
    Ok(Link { tx, rx, notices })
}

/// Move packets until the port fails, or (`Ok`) nobody needs it any more.
fn carry(
    port: &mut dyn Port,
    lora: &LoRa,
    out: &mut mpsc::Receiver<Vec<u8>>,
    heard: &mpsc::Sender<Vec<u8>>,
    note: &mpsc::Sender<String>,
) -> std::io::Result<()> {
    let mut d = Deframer::default();
    let mut last_error = None;
    // The device holds only a packet or two, and drops what doesn't fit. Give
    // it each one when it has had time to send the one before.
    let mut free_at = Instant::now();
    loop {
        let mut buf = [0; 512];
        let n = port.read(&mut buf, POLL)?;
        for (cmd, data) in buf[..n].iter().filter_map(|b| d.push(*b)) {
            match cmd {
                CMD_DATA if data.len() <= MTU => {
                    if let Err(mpsc::error::TrySendError::Closed(_)) = heard.try_send(data) {
                        return Ok(());
                    }
                }
                CMD_ERROR if last_error.as_ref() != Some(&data) => {
                    let _ = note.try_send(format!("the RNode reports {}", error_name(&data)));
                    last_error = Some(data);
                }
                _ => {}
            }
        }
        if Instant::now() >= free_at {
            match out.try_recv() {
                Ok(pkt) => {
                    port.write(&frame(CMD_DATA, &pkt))?;
                    let ms = lora.airtime_ms(pkt.len()) as u64 + 20;
                    free_at = Instant::now() + Duration::from_millis(ms);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
    }
}

#[cfg(unix)]
pub fn open_port(path: &str) -> Result<Box<dyn Port>> {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    struct Tty(std::fs::File);

    impl Port for Tty {
        fn read(&mut self, buf: &mut [u8], wait: Duration) -> std::io::Result<usize> {
            let mut p = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one pollfd, which lives across the call.
            match unsafe { libc::poll(&mut p, 1, wait.as_millis() as i32) } {
                0 => return Ok(0),
                n if n < 0 => {
                    let e = Error::last_os_error();
                    return if e.kind() == ErrorKind::Interrupted { Ok(0) } else { Err(e) };
                }
                _ => {}
            }
            match self.0.read(buf) {
                // Readable, but empty: the other end is gone.
                Ok(0) => Err(Error::new(ErrorKind::BrokenPipe, "unplugged")),
                Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
                    Ok(0)
                }
                r => r,
            }
        }

        fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
            self.0.write_all(data)
        }
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(path)
        .with_context(|| format!("open {path}"))?;
    let fd = file.as_raw_fd();
    // SAFETY: plain libc calls on a descriptor we own; the termios struct is
    // filled in by tcgetattr before anything reads it.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return Err(Error::last_os_error())
                .with_context(|| format!("{path}: not a serial port"));
        }
        // Raw, 115200 baud, 8 data bits, no parity.
        libc::cfmakeraw(&mut t);
        libc::cfsetispeed(&mut t, libc::B115200);
        libc::cfsetospeed(&mut t, libc::B115200);
        t.c_cflag |= libc::CLOCAL | libc::CREAD;
        t.c_cc[libc::VMIN] = 1;
        t.c_cc[libc::VTIME] = 0;
        if libc::tcsetattr(fd, libc::TCSANOW, &t) != 0 {
            return Err(Error::last_os_error()).context("tcsetattr");
        }
    }
    Ok(Box::new(Tty(file)))
}

#[cfg(windows)]
pub fn open_port(path: &str) -> Result<Box<dyn Port>> {
    struct Com(Box<dyn serialport::SerialPort>);

    impl Port for Com {
        fn read(&mut self, buf: &mut [u8], wait: Duration) -> std::io::Result<usize> {
            self.0.set_timeout(wait).map_err(Error::other)?;
            match std::io::Read::read(&mut self.0, buf) {
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => Ok(0),
                r => r,
            }
        }

        fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
            self.0.set_timeout(Duration::from_secs(2)).map_err(Error::other)?;
            std::io::Write::write_all(&mut self.0, data)
        }
    }

    let port = serialport::new(path, 115_200)
        .timeout(POLL)
        .open()
        .with_context(|| format!("open {path}"))?;
    Ok(Box::new(Com(port)))
}

#[cfg(not(any(unix, windows)))]
pub fn open_port(_path: &str) -> Result<Box<dyn Port>> {
    bail!("RNode links aren't supported on this system")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Arc, Mutex};

    const CFG: RnodeConfig =
        RnodeConfig { freq_hz: 869_525_000, bw_hz: 125_000, sf: 7, cr: 5, txp_dbm: 14 };

    /// The device's end of a pseudo-terminal, and the path to open ours by.
    fn pty() -> (std::fs::File, String) {
        let (mut a, mut b) = (0, 0);
        // SAFETY: openpty fills in two descriptors that we then own, and
        // ttyname's result is copied before anything else can overwrite it.
        unsafe {
            assert_eq!(
                libc::openpty(
                    &mut a,
                    &mut b,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                0
            );
            let mut name = [0; 128];
            assert_eq!(libc::ttyname_r(b, name.as_mut_ptr(), name.len()), 0);
            let path = std::ffi::CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned();
            // Kept open: a pty with no user yet reports a hangup.
            std::mem::forget(OwnedFd::from_raw_fd(b));
            (std::fs::File::from_raw_fd(a), path)
        }
    }

    type Lie = fn(u8, Vec<u8>) -> Option<Vec<u8>>;
    type Sent = Arc<Mutex<Vec<(Instant, Vec<u8>)>>>;

    /// An RNode that answers like the firmware, with `lie` to change replies.
    /// Echoes nothing; stores the packets it was given.
    fn device(mut dev: std::fs::File, lie: Lie) -> Sent {
        let sent = Sent::default();
        let log = sent.clone();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut d = Deframer::default();
            let mut buf = [0; 256];
            while let Ok(n) = dev.read(&mut buf) {
                if n == 0 {
                    return;
                }
                for (cmd, data) in buf[..n].iter().filter_map(|b| d.push(*b)) {
                    if cmd == CMD_DATA {
                        if data == b"unplug" {
                            return;
                        }
                        log.lock().unwrap().push((Instant::now(), data));
                        let _ = dev.write_all(&frame(CMD_DATA, b"heard this"));
                        continue;
                    }
                    let data = if cmd == CMD_DETECT { vec![DETECT_RESP] } else { data };
                    if let Some(r) = lie(cmd, data) {
                        let _ = dev.write_all(&frame(cmd, &r));
                    }
                }
            }
        });
        sent
    }

    fn open_at(path: String) -> Opener {
        Box::new(move || open_port(&path))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn carries_packets_at_the_speed_of_the_air() {
        let (dev, path) = pty();
        let sent = device(dev, |_, d| Some(d));
        let lora = LoRa { sf: 7, ..LoRa::default() };
        let mut l = start(open_at(path), CFG, lora).unwrap();
        for _ in 0..3 {
            l.tx.send(vec![7; 64]).await.unwrap();
        }
        for _ in 0..3 {
            let got = tokio::time::timeout(Duration::from_secs(5), l.rx.recv()).await.unwrap();
            assert_eq!(got.unwrap(), b"heard this");
        }
        let sent = sent.lock().unwrap();
        let gap = Duration::from_millis(lora.airtime_ms(64) as u64);
        assert!(sent.windows(2).all(|w| w[1].0 - w[0].0 >= gap), "one at a time");
    }

    #[test]
    fn notices_a_wrong_device_or_refused_settings() {
        let try_with = |lie: Lie| {
            let (dev, path) = pty();
            device(dev, lie);
            start(open_at(path), CFG, LoRa::default()).err().map(|e| e.to_string())
        };
        let cases: [(Lie, &str); 4] = [
            (|_, _| None, "no RNode"),
            (|c, d| Some(if c == CMD_FREQUENCY { vec![0; 4] } else { d }), "869525000"),
            (|c, d| Some(if c == CMD_TXPOWER { vec![2] } else { d }), "transmit power"),
            (|c, d| Some(if c == CMD_RADIO_STATE { vec![0] } else { d }), "didn't turn on"),
        ];
        std::thread::scope(|s| {
            for (lie, want) in cases {
                s.spawn(move || {
                    let e = try_with(lie).unwrap_or_default();
                    assert!(e.contains(want), "{want}: {e:?}");
                });
            }
        });
        assert!(start(open_at("/dev/null".into()), CFG, LoRa::default()).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn comes_back_after_being_unplugged() {
        let (dev, path) = pty();
        device(dev, |_, d| Some(d));
        let at = Arc::new(Mutex::new(path));
        let now_at = at.clone();
        let open: Opener = Box::new(move || {
            let path = now_at.lock().unwrap().clone();
            open_port(&path)
        });
        let mut l = start(open, CFG, LoRa { sf: 7, ..LoRa::default() }).unwrap();
        l.tx.send(b"unplug".to_vec()).await.unwrap();
        let wait = Duration::from_secs(10);
        let note = tokio::time::timeout(wait, l.notices.recv()).await.unwrap().unwrap();
        assert!(note.contains("gone"), "{note}");
        let (dev, path) = pty();
        device(dev, |_, d| Some(d));
        *at.lock().unwrap() = path;
        let note = tokio::time::timeout(wait, l.notices.recv()).await.unwrap().unwrap();
        assert!(note.contains("back"), "{note}");
        l.tx.send(vec![1; 10]).await.unwrap();
        let got = tokio::time::timeout(wait, l.rx.recv()).await.unwrap();
        assert_eq!(got.unwrap(), b"heard this");
    }

    #[test]
    fn a_plain_file_descriptor_check() {
        // ttys report hangups through poll, not as an endless empty read.
        let (dev, path) = pty();
        let mut p = open_port(&path).unwrap();
        assert_eq!(p.read(&mut [0; 8], Duration::from_millis(5)).unwrap(), 0);
        assert!(dev.as_raw_fd() >= 0);
        drop(dev);
        assert!(p.read(&mut [0; 8], Duration::from_millis(200)).is_err());
    }
}
