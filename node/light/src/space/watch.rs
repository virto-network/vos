//! A value with a number that grows at each change of it, waited on by
//! threads and by futures of any runtime. The number starts anywhere, so one
//! kept from another watch is not taken for this one's. Nothing is called back under its
//! lock: a task is woken once it is let go.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

pub(super) struct Watch<T> {
    inner: Mutex<Inner<T>>,
}

struct Inner<T> {
    value: T,
    number: u64,
    /// Nothing changes it any more: every wait ends.
    closed: bool,
    /// The tasks waiting, each under the name its future took.
    waiting: Vec<(u64, Waker)>,
    names: u64,
}

/// Where a watch's number starts: drawn, never 0, and with room to grow
/// within what a double holds exactly.
fn drawn() -> u64 {
    let mut bytes = [0; 8];
    let _ = getrandom::getrandom(&mut bytes);
    1 + (u64::from_le_bytes(bytes) >> 12)
}

impl<T> Watch<T> {
    pub(super) fn new(value: T) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                value,
                number: drawn(),
                closed: false,
                waiting: Vec::new(),
                names: 0,
            }),
        })
    }

    fn inner(&self) -> MutexGuard<'_, Inner<T>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn number(&self) -> u64 {
        self.inner().number
    }

    /// The value as `change` leaves it, and its number: one more when
    /// `change` says it changed, every wait then woken.
    pub(super) fn turn<R>(&self, change: impl FnOnce(&mut T) -> (bool, R)) -> (u64, R) {
        let mut inner = self.inner();
        let (changed, result) = change(&mut inner.value);
        let mut woken = Vec::new();
        if changed {
            inner.number += 1;
            woken = std::mem::take(&mut inner.waiting);
        }
        let number = inner.number;
        drop(inner);
        wake(woken);
        (number, result)
    }

    /// Every wait on it ended, now and from now on.
    pub(super) fn close(&self) {
        let mut inner = self.inner();
        inner.closed = true;
        let woken = std::mem::take(&mut inner.waiting);
        drop(inner);
        wake(woken);
    }

    /// A wait for its number to be other than `seen`: that number once it is other than `seen`, `None`
    /// once it closed unchanged.
    pub(super) fn past(self: &Arc<Self>, seen: u64) -> Past<T> {
        Past {
            watch: Arc::clone(self),
            seen,
            name: None,
        }
    }
}

fn wake(woken: Vec<(u64, Waker)>) {
    for (_, waker) in woken {
        waker.wake();
    }
}

/// A thread woken as a task is.
#[derive(Default)]
struct Parked {
    woken: Mutex<bool>,
    turned: Condvar,
}

impl Wake for Parked {
    fn wake(self: Arc<Self>) {
        *self.woken.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.turned.notify_one();
    }
}

/// What `future` comes to, the calling thread blocked until then and for
/// `long` at most: none past that.
pub(super) fn wait<F: Future>(future: F, long: Duration) -> Option<F::Output> {
    let until = Instant::now().checked_add(long);
    let parked = Arc::new(Parked::default());
    let waker = Waker::from(Arc::clone(&parked));
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return Some(output);
        }
        let mut woken = parked.woken.lock().unwrap_or_else(|e| e.into_inner());
        while !std::mem::take(&mut *woken) {
            let left = until.map_or(Duration::MAX, |until| {
                until.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                return None;
            }
            let waited = parked.turned.wait_timeout(woken, left);
            woken = waited.unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

/// The wait of [`Watch::past`]: dropped, it leaves nothing behind.
pub(super) struct Past<T> {
    watch: Arc<Watch<T>>,
    seen: u64,
    /// The name its waker is kept under, once it waited.
    name: Option<u64>,
}

impl<T> Future for Past<T> {
    type Output = Option<u64>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut inner = this.watch.inner();
        if inner.number != this.seen {
            return Poll::Ready(Some(inner.number));
        }
        if inner.closed {
            return Poll::Ready(None);
        }
        let name = *this.name.get_or_insert_with(|| {
            inner.names += 1;
            inner.names
        });
        let waker = context.waker().clone();
        // The one it replaces is dropped once the lock is let go.
        let replaced = match inner.waiting.iter_mut().find(|(of, _)| *of == name) {
            Some((_, kept)) => Some(std::mem::replace(kept, waker)),
            None => {
                inner.waiting.push((name, waker));
                None
            }
        };
        drop(inner);
        drop(replaced);
        Poll::Pending
    }
}

impl<T> Drop for Past<T> {
    fn drop(&mut self) {
        let Some(name) = self.name else { return };
        let mut inner = self.watch.inner();
        let at = inner.waiting.iter().position(|(of, _)| *of == name);
        let waker = at.map(|at| inner.waiting.swap_remove(at));
        drop(inner);
        drop(waker);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll<T>(past: &mut Past<T>, woken: &Arc<Woken>) -> Poll<Option<u64>> {
        let waker = Waker::from(Arc::clone(woken));
        Pin::new(past).poll(&mut Context::from_waker(&waker))
    }

    /// A wait is woken once at a change, however often it was polled, never
    /// by a turn that changed nothing, and holds no waker once dropped.
    #[test]
    fn a_wait_is_woken_at_a_change_and_leaves_nothing_behind() {
        let watch = Watch::new(0);
        let woken = Arc::new(Woken::default());
        let seen = watch.number();
        let mut past = watch.past(seen);
        assert_eq!(poll(&mut past, &woken), Poll::Pending);
        assert_eq!(poll(&mut past, &woken), Poll::Pending);
        assert_eq!(watch.turn(|_| (false, ())), (seen, ()));
        assert_eq!(woken.0.load(Ordering::SeqCst), 0);
        let (number, ()) = watch.turn(|value| {
            *value = 1;
            (true, ())
        });
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);
        assert_eq!(poll(&mut past, &woken), Poll::Ready(Some(number)));

        let mut dropped = watch.past(number);
        assert_eq!(poll(&mut dropped, &woken), Poll::Pending);
        assert_eq!(watch.inner().waiting.len(), 1);
        drop(dropped);
        assert_eq!(watch.inner().waiting.len(), 0);
    }

    /// A watch closed ends every wait: a thread's, a task's, and those made
    /// after.
    #[test]
    fn a_closed_watch_ends_every_wait() {
        let watch = Watch::new(());
        let woken = Arc::new(Woken::default());
        let seen = watch.number();
        let mut past = watch.past(seen);
        assert_eq!(poll(&mut past, &woken), Poll::Pending);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| wait(watch.past(seen), Duration::MAX));
            watch.close();
            assert_eq!(waiting.join().unwrap(), Some(None));
        });
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);
        assert_eq!(poll(&mut past, &woken), Poll::Ready(None));
        assert_eq!(wait(watch.past(seen), Duration::MAX), Some(None));
    }

    /// A thread waits for its time at most.
    #[test]
    fn a_wait_ends_at_its_time() {
        let watch = Watch::new(());
        let number = watch.number();
        assert_eq!(wait(watch.past(number), Duration::from_millis(1)), None);
        let past = wait(watch.past(0), Duration::ZERO);
        assert_eq!(past, Some(Some(number)), "past it already");
    }
}
