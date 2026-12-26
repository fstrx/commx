//! Keep the machine awake while rooms are live, and notice when it slept anyway.

#[cfg(not(windows))]
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Something holding the machine awake; released on drop/kill.
enum Inhibitor {
    /// caffeinate / systemd-inhibit
    #[cfg(not(windows))]
    Child(Child),
    /// Windows: SetThreadExecutionState is per-thread, so a dedicated thread
    /// holds it until told to stop.
    #[cfg(windows)]
    Thread(std::sync::mpsc::Sender<()>),
}

impl Inhibitor {
    fn alive(&mut self) -> bool {
        match self {
            #[cfg(not(windows))]
            Inhibitor::Child(c) => matches!(c.try_wait(), Ok(None)),
            #[cfg(windows)]
            Inhibitor::Thread(_) => true,
        }
    }

    fn release(self) {
        match self {
            #[cfg(not(windows))]
            Inhibitor::Child(mut c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            #[cfg(windows)]
            Inhibitor::Thread(stop) => drop(stop),
        }
    }
}

pub struct Power {
    enabled: bool,
    child: Option<Inhibitor>,
    /// When the helper may be started again, and how long it lasted before.
    retry_at: Option<Instant>,
    started: Instant,
    last_mono: Instant,
    last_all: Duration,
    /// Refreshed in the background: asking can take a while.
    battery: Arc<AtomicBool>,
    battery_at: Option<Instant>,
}

/// A helper that quits this soon isn't working (not installed properly, not
/// allowed); wait before trying again.
const RETRY: Duration = Duration::from_secs(60);

/// A clock that keeps running while the machine sleeps and that nobody can
/// set, unlike the wall clock: a time correction isn't sleep.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn sleepless_clock() -> Duration {
    #[cfg(target_os = "macos")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC_RAW;
    #[cfg(not(target_os = "macos"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(CLOCK, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn sleepless_clock() -> Duration {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default()
}

/// How long the machine was suspended between two ticks: `Instant` stops
/// during sleep on macOS and Linux, [`sleepless_clock`] doesn't.
pub fn sleep_gap(mono_elapsed: Duration, wall_elapsed: Duration) -> Duration {
    let gap = wall_elapsed.saturating_sub(mono_elapsed);
    // Ignore drift and scheduling noise.
    if gap < Duration::from_secs(2) {
        Duration::ZERO
    } else {
        gap
    }
}

impl Power {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            child: None,
            retry_at: None,
            started: Instant::now(),
            last_mono: Instant::now(),
            last_all: sleepless_clock(),
            battery: Arc::new(AtomicBool::new(false)),
            battery_at: None,
        }
    }

    /// Hold the sleep inhibitor iff some room is live.
    pub fn set_active(&mut self, active: bool) {
        if let Some(c) = &mut self.child {
            if !c.alive() {
                self.child = None;
                self.retry_at = (self.started.elapsed() < RETRY).then(|| Instant::now() + RETRY);
            }
        }
        let may_try = self.retry_at.is_none_or(|t| Instant::now() >= t);
        if active && self.enabled && self.child.is_none() && may_try {
            self.child = spawn_inhibitor();
            self.started = Instant::now();
            if self.child.is_none() {
                self.retry_at = Some(Instant::now() + RETRY);
            }
        } else if !active {
            self.release();
        }
    }

    fn release(&mut self) {
        if let Some(c) = self.child.take() {
            c.release();
        }
    }

    /// Returns how long we were asleep since the previous tick (zero normally).
    pub fn tick(&mut self) -> Duration {
        let mono = Instant::now();
        let all = sleepless_clock();
        let gap = sleep_gap(mono.duration_since(self.last_mono), all.saturating_sub(self.last_all));
        self.last_mono = mono;
        self.last_all = all;
        gap
    }

    pub fn label(&mut self) -> String {
        if !self.enabled {
            return "keep-awake off".into();
        }
        if self.child.is_none() {
            return "keep-awake idle".into();
        }
        if self.on_battery() {
            "keep-awake on · battery: lid close will still sleep".into()
        } else {
            "keep-awake on".into()
        }
    }

    /// The last answer; asks again in the background when it's getting old.
    fn on_battery(&mut self) -> bool {
        if self.battery_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            self.battery_at = Some(Instant::now());
            let out = self.battery.clone();
            std::thread::spawn(move || out.store(ask_battery(), Ordering::Relaxed));
        }
        self.battery.load(Ordering::Relaxed)
    }
}

#[cfg(windows)]
fn ask_battery() -> bool {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut st: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetSystemPowerStatus(&mut st) } != 0;
    ok && st.ACLineStatus == 0
}

#[cfg(not(windows))]
fn ask_battery() -> bool {
    cfg!(target_os = "macos")
        && Command::new("pmset")
            .args(["-g", "batt"])
            .stdin(Stdio::null())
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("Battery Power"))
}

impl Drop for Power {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(windows)]
fn spawn_inhibitor() -> Option<Inhibitor> {
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
    };
    let (stop, rx) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("commx-keepawake".into())
        .spawn(move || {
            unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
            // Blocks until the sender is dropped.
            let _ = rx.recv();
            unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
        })
        .ok()?;
    Some(Inhibitor::Thread(stop))
}

#[cfg(not(windows))]
fn spawn_inhibitor() -> Option<Inhibitor> {
    let pid = std::process::id().to_string();
    let mut cmd = if cfg!(target_os = "macos") {
        // -i idle sleep, -s system sleep on AC, -w exit when we exit.
        let mut c = Command::new("caffeinate");
        c.args(["-i", "-s", "-w", &pid]);
        c
    } else if cfg!(target_os = "linux") {
        let mut c = Command::new("systemd-inhibit");
        c.args([
            "--what=sleep:idle",
            "--who=commxd",
            "--why=active commx rooms",
            "--mode=block",
            "sh",
            "-c",
            &format!("while kill -0 {pid} 2>/dev/null; do sleep 5; done"),
        ]);
        c
    } else {
        return None;
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
        .map(Inhibitor::Child)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleepless_clock_runs() {
        let (a, m) = (sleepless_clock(), Instant::now());
        std::thread::sleep(Duration::from_millis(50));
        let (d, m) = (sleepless_clock() - a, m.elapsed());
        assert!(d >= Duration::from_millis(45) && d.abs_diff(m) < Duration::from_millis(20));
    }

    #[test]
    fn detects_sleep_gap() {
        let s = Duration::from_secs;
        assert_eq!(sleep_gap(s(1), s(1)), Duration::ZERO);
        assert_eq!(sleep_gap(s(1), Duration::from_millis(2500)), Duration::ZERO);
        assert_eq!(sleep_gap(s(1), s(61)), s(60));
        // wall clock stepped backwards
        assert_eq!(sleep_gap(s(5), s(0)), Duration::ZERO);
    }
}
