//! Noticing that the machine slept: a node that was asleep past the grace
//! window was gone, whatever its connections look like now.

use std::time::{Duration, Instant};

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
fn sleep_gap(mono_elapsed: Duration, wall_elapsed: Duration) -> Duration {
    let gap = wall_elapsed.saturating_sub(mono_elapsed);
    // Ignore drift and scheduling noise.
    if gap < Duration::from_secs(2) {
        Duration::ZERO
    } else {
        gap
    }
}

pub struct SleepWatch {
    last_mono: Instant,
    last_all: Duration,
}

impl Default for SleepWatch {
    fn default() -> Self {
        Self { last_mono: Instant::now(), last_all: sleepless_clock() }
    }
}

impl SleepWatch {
    /// How long we were asleep since the previous tick (zero normally).
    pub fn tick(&mut self) -> Duration {
        let mono = Instant::now();
        let all = sleepless_clock();
        let gap = sleep_gap(mono.duration_since(self.last_mono), all.saturating_sub(self.last_all));
        self.last_mono = mono;
        self.last_all = all;
        gap
    }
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
