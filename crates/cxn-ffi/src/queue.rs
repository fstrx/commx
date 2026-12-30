//! What arrives, until a C program takes it: with a call that waits, or after
//! `poll` said that something is there.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub enum Taken<T> {
    Item(T),
    /// Not in time.
    Nothing,
    /// And there never will be.
    Over,
}

/// Which one to lose when nobody takes them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Full {
    LoseOldest,
    LoseNewest,
}

struct State<T> {
    items: VecDeque<T>,
    over: bool,
    bell: Option<Bell>,
}

pub struct Queue<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
    room: usize,
    full: Full,
}

impl<T> Queue<T> {
    pub fn new(room: usize, full: Full) -> Self {
        let state = State { items: VecDeque::new(), over: false, bell: None };
        Self { state: Mutex::new(state), changed: Condvar::new(), room, full }
    }

    fn state(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn push(&self, item: T) {
        let mut st = self.state();
        if st.items.len() >= self.room {
            if self.full == Full::LoseNewest {
                return;
            }
            st.items.pop_front();
        }
        st.items.push_back(item);
        st.ring();
        self.changed.notify_one();
    }

    /// Nothing more comes. What's here can still be taken.
    pub fn end(&self) {
        let mut st = self.state();
        st.over = true;
        st.ring();
        self.changed.notify_all();
    }

    /// Wait for the next one: as long as it takes without a `limit`.
    pub fn take(&self, limit: Option<Duration>) -> Taken<T> {
        let until = limit.and_then(|l| Instant::now().checked_add(l));
        let mut st = self.state();
        loop {
            if let Some(item) = st.items.pop_front() {
                st.ring();
                return Taken::Item(item);
            }
            if st.over {
                return Taken::Over;
            }
            st = match until {
                None => self.changed.wait(st).unwrap_or_else(|e| e.into_inner()),
                Some(t) => {
                    let left = t.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Taken::Nothing;
                    }
                    self.changed.wait_timeout(st, left).unwrap_or_else(|e| e.into_inner()).0
                }
            };
        }
    }

    /// `f` gets a socket that is readable while there's something to take, or
    /// nothing more to wait for. It lives as long as the queue.
    pub fn with_bell<R>(&self, f: impl FnOnce(&TcpStream) -> R) -> std::io::Result<R> {
        let mut st = self.state();
        if st.bell.is_none() {
            st.bell = Some(Bell::new()?);
            st.ring();
        }
        match &st.bell {
            Some(b) => Ok(f(&b.outside)),
            None => unreachable!(),
        }
    }
}

impl<T> State<T> {
    fn ring(&mut self) {
        let on = self.over || !self.items.is_empty();
        if let Some(b) = &mut self.bell {
            b.set(on);
        }
    }
}

/// One byte waits in it, or none.
struct Bell {
    inside: TcpStream,
    outside: TcpStream,
    on: bool,
}

impl Bell {
    fn new() -> std::io::Result<Self> {
        let (inside, outside) = cxn::local_pair()?;
        // Only if the program read our byte itself, which it shouldn't.
        outside.set_read_timeout(Some(Duration::from_millis(100)))?;
        Ok(Self { inside, outside, on: false })
    }

    fn set(&mut self, on: bool) {
        if on != self.on {
            self.on = on;
            let _ = match on {
                true => self.inside.write_all(&[1]),
                false => self.outside.read_exact(&mut [0]),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Option<Duration> = Some(Duration::ZERO);

    fn all(q: &Queue<u8>) -> Vec<u8> {
        std::iter::from_fn(|| match q.take(NOW) {
            Taken::Item(n) => Some(n),
            _ => None,
        })
        .collect()
    }

    fn rings(q: &Queue<u8>) -> bool {
        q.with_bell(|s| {
            // The other end is in this process, so it's there as good as at once.
            std::thread::sleep(Duration::from_millis(20));
            s.set_nonblocking(true).unwrap();
            let there = s.peek(&mut [0; 9]);
            s.set_nonblocking(false).unwrap();
            assert!(!matches!(there, Ok(0 | 2..)), "one byte or none");
            there.is_ok()
        })
        .unwrap()
    }

    #[test]
    fn no_more_than_there_is_room_for() {
        for (full, left) in [(Full::LoseOldest, [3, 4, 5]), (Full::LoseNewest, [1, 2, 3])] {
            let q = Queue::new(3, full);
            (1..=5).for_each(|n| q.push(n));
            assert_eq!(all(&q), left);
        }
    }

    #[test]
    fn the_bell_rings_while_something_is_there() {
        let q = Queue::new(2, Full::LoseOldest);
        q.push(1);
        assert!(rings(&q), "it was there before the bell");
        q.push(2);
        q.push(3);
        assert!(matches!(q.take(NOW), Taken::Item(2)));
        assert!(rings(&q));
        assert!(matches!(q.take(NOW), Taken::Item(3)));
        assert!(!rings(&q));
        assert!(matches!(q.take(NOW), Taken::Nothing));
        q.push(4);
        q.end();
        assert!(matches!(q.take(NOW), Taken::Item(4)), "what's here can still be taken");
        assert!(rings(&q), "that it's over is worth waking up for, too");
        assert!(matches!(q.take(None), Taken::Over));
    }

    #[test]
    fn those_who_wait_are_woken() {
        let q = Queue::new(9, Full::LoseOldest);
        std::thread::scope(|s| {
            let waits: Vec<_> = (0..3).map(|_| s.spawn(|| q.take(None))).collect();
            std::thread::sleep(Duration::from_millis(50));
            q.push(1);
            std::thread::sleep(Duration::from_millis(50));
            q.end();
            let got = waits.into_iter().map(|w| w.join().unwrap());
            assert_eq!(got.filter(|t| matches!(t, Taken::Item(1))).count(), 1);
        });
    }
}
