//! A queue for things that are only worth having for a while. What has waited
//! too long is thrown out, and if there's no room, the oldest goes: whoever
//! waits for a game or a call wants the newest.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

struct State<T> {
    items: VecDeque<(Option<Instant>, T)>,
    closed: bool,
}

struct Inner<T> {
    room: usize,
    st: Mutex<State<T>>,
    wake: Notify,
}

/// Clones are the same queue.
pub(crate) struct Fading<T>(Arc<Inner<T>>);

impl<T> Clone for Fading<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Fading<T> {
    pub fn new(room: usize) -> Self {
        let st = State { items: VecDeque::new(), closed: false };
        Self(Arc::new(Inner { room, st: Mutex::new(st), wake: Notify::new() }))
    }

    fn st(&self) -> MutexGuard<'_, State<T>> {
        self.0.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Never waits. `life`: how long it may stay here, `None` for any time.
    pub fn push(&self, life: Option<Duration>, item: T) {
        let mut st = self.st();
        if st.closed {
            return;
        }
        let gone = if st.items.len() >= self.0.room { st.items.pop_front() } else { None };
        st.items.push_back((life.map(|l| Instant::now() + l), item));
        drop(st);
        drop(gone);
        self.0.wake.notify_one();
    }

    /// The oldest that's still good. `None` once it's closed and empty.
    pub async fn next(&self) -> Option<T> {
        loop {
            {
                let mut st = self.st();
                let now = Instant::now();
                while let Some((until, item)) = st.items.pop_front() {
                    if until.is_none_or(|t| now <= t) {
                        return Some(item);
                    }
                }
                if st.closed {
                    // For whoever else waits.
                    self.0.wake.notify_one();
                    return None;
                }
            }
            self.0.wake.notified().await;
        }
    }

    /// Nothing more goes in.
    pub fn close(&self) {
        self.st().closed = true;
        self.0.wake.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_oldest_goes_first_and_the_late_do_too() {
        let q = Fading::new(3);
        for i in 0..5 {
            q.push(None, i);
        }
        assert_eq!((q.next().await, q.next().await, q.next().await), (Some(2), Some(3), Some(4)));

        let ms = |n| Some(Duration::from_millis(n));
        q.push(ms(10), 1);
        q.push(ms(5000), 2);
        q.push(ms(10), 3);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(q.next().await, Some(2));
        let empty = tokio::time::timeout(Duration::from_millis(30), q.next()).await;
        assert!(empty.is_err(), "the last one was late too, and there's nothing else");

        let (a, b) = (q.clone(), q.clone());
        let both = tokio::spawn(async move { tokio::join!(a.next(), b.next()) });
        tokio::task::yield_now().await;
        q.push(None, 7);
        q.close();
        q.push(None, 8);
        let (a, b) = both.await.unwrap();
        assert_eq!([a, b].into_iter().flatten().collect::<Vec<_>>(), [7]);
    }
}
