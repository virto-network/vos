//! When a pass runs by itself: about [`PASS_EVERY_MS`] after the last, at the time
//! the status turns by the clock ([`Status::turns`](super::Status::turns)),
//! and sooner after one that failed; at once for a space held as it opens.
//! The time between two is drawn ([`Around::draw`]). One thread runs them,
//! started with the first thing there is to follow, and sleeps until the next
//! is due or the space changes: with no space it waits for one. A pass that
//! panics is one that failed.

use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use super::own::{Around, Own};
use super::watch::Watch;
use super::{Changed, Error, Host, Passed, Personal, failed};

/// How long after a pass the next one runs, in the mean: between half and
/// one and a half of it.
pub const PASS_EVERY_MS: u64 = 15 * 60_000;
const EVERY: Duration = Duration::from_millis(PASS_EVERY_MS);
/// How long after a pass that failed the next one runs, in the mean: twice as
/// long after each that fails again, [`PASS_EVERY_MS`] at most. And the least time
/// between two passes the clock asks for.
const AGAIN: Duration = Duration::from_secs(60);

pub(super) struct Schedule {
    around: Arc<dyn Around>,
    /// Whether passes run by themselves.
    on: bool,
    space: OnceLock<Weak<Personal<Own>>>,
    thread: Mutex<Thread>,
    times: Arc<Watch<Times>>,
}

enum Thread {
    Unstarted,
    Started(JoinHandle<()>),
    Closed,
}

/// When the next pass is due, in [`Around::ticks`].
#[derive(Default)]
struct Times {
    /// None while there is no space to follow.
    next: Option<Duration>,
    last: Option<Duration>,
    /// When the status turns, by the device's clock.
    turns: Option<u64>,
    /// The passes that failed since one did not.
    failed: u32,
    found: Option<Passed>,
}

impl Times {
    /// How long until a pass is due at `ticks` and the device's time `now`.
    fn left(&self, ticks: Duration, now: u64) -> Option<Duration> {
        let next = self.next?.saturating_sub(ticks);
        let turn = self.turns.map(|turns| {
            let least = self.last.map_or(Duration::ZERO, |last| last + AGAIN);
            Duration::from_millis(turns.saturating_sub(now)).max(least.saturating_sub(ticks))
        });
        Some(turn.map_or(next, |turn| turn.min(next)))
    }

    /// A pass ended at `ticks`, well or not (`None`: told to stop), the
    /// time to the next drawn by `draw`.
    fn passed(
        &mut self,
        ticks: Duration,
        well: Option<bool>,
        draw: impl FnOnce(Duration) -> Duration,
    ) {
        let mean = match well {
            Some(true) => {
                self.failed = 0;
                EVERY
            }
            Some(false) => {
                let long = AGAIN.saturating_mul(1 << self.failed.min(4));
                self.failed += 1;
                long.min(EVERY)
            }
            None => AGAIN,
        };
        self.next = Some(ticks + draw(mean));
        self.last = Some(ticks);
        self.turns = None;
    }
}

impl Schedule {
    pub(super) fn new(around: Arc<dyn Around>, on: bool) -> Self {
        Self {
            around,
            on,
            space: OnceLock::new(),
            thread: Mutex::new(Thread::Unstarted),
            times: Watch::new(Times::default()),
        }
    }

    /// The passes are `space`'s, the first due at once if it holds a group.
    pub(super) fn follow(&self, space: &Arc<Personal<Own>>) {
        let _ = self.space.set(Arc::downgrade(space));
        if space.grouped() {
            let now = self.around.ticks();
            self.times.turn(|times| (true, times.next = Some(now)));
            self.start();
        }
    }

    /// The thread started, if passes run by themselves and it is not.
    pub(super) fn start(&self) {
        let Some(space) = self.space.get().filter(|_| self.on) else {
            return;
        };
        let mut thread = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*thread, Thread::Unstarted) {
            let (space, around) = (Weak::clone(space), Arc::clone(&self.around));
            let times = Arc::clone(&self.times);
            let named = std::thread::Builder::new().name("vos-pass".into());
            // One that does not start is tried again at the next request.
            if let Ok(started) = named.spawn(move || run(&space, &*around, &times)) {
                *thread = Thread::Started(started);
            }
        }
    }

    /// The thread ended and joined, its pass told to stop before.
    pub(super) fn close(&self) {
        let thread = {
            let mut thread = self.thread.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *thread, Thread::Closed)
        };
        self.times.close();
        self.times.turn(|_| (true, ()));
        if let Thread::Started(thread) = thread {
            let _ = thread.join();
        }
    }

    fn closed(&self) -> bool {
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner());
        matches!(*thread, Thread::Closed)
    }

    /// What the last pass found.
    pub(super) fn found(&self) -> Option<Passed> {
        self.times.turn(|times| (false, times.found.clone())).1
    }
}

/// A pass of `space` now, the next one due by how it ended. One refused
/// before it began leaves the schedule, and the follows a flow left, as they
/// were.
pub(super) fn pass(space: &Personal<Own>) -> Result<Passed, Error> {
    begin(space).1
}

/// [`pass`], and whether it began.
fn begin(space: &Personal<Own>) -> (bool, Result<Passed, Error>) {
    let mut begun = false;
    let passed = space.pass_at(|| {
        begun = true;
        // It makes the follows a flow left.
        space.drop_behind();
        let one = space.host.pass_begins();
        (space.host.now(), one)
    });
    if !begun {
        return (false, passed);
    }
    ended(space, passed.as_ref().map(|passed| passed.stopped.as_ref()));
    if let Ok(found) = &passed {
        keep(space, found);
    }
    (true, passed)
}

/// `found` what the last pass found.
fn keep(space: &Personal<Own>, found: &Passed) {
    let (_, news) = space.host.schedule.times.turn(|times| {
        let news = times.found.as_ref() != Some(found);
        times.found = Some(found.clone());
        (false, news)
    });
    if news {
        // Another version, so whoever shows the status reads it too.
        space.said.turn(|_| (true, ()));
    }
}

/// A pass, or the follows a flow left, ended: why it stopped short, if it
/// did.
fn ended(space: &Personal<Own>, stopped: Result<Option<&Error>, &Error>) {
    let well = match stopped {
        Ok(None) => Some(true),
        Ok(Some(Error::Stopped)) | Err(Error::Stopped) => None,
        Ok(Some(_)) | Err(_) => Some(false),
    };
    let schedule = &space.host.schedule;
    let ticks = schedule.around.ticks();
    let draw = |mean| schedule.around.draw(mean);
    schedule
        .times
        .turn(|times| (true, times.passed(ticks, well, draw)));
}

/// The schedule's thread: whatever is due done, then a sleep until the next
/// is, or something changed. It holds the space only while it reads it.
fn run(space: &Weak<Personal<Own>>, around: &dyn Around, times: &Arc<Watch<Times>>) {
    loop {
        let (changed, turned, until) = {
            let Some(space) = space.upgrade() else {
                return;
            };
            if space.host.schedule.closed() {
                return;
            }
            // Its number before anything is read: a change after wakes it.
            let turned = times.past(times.number());
            // What a panic leaves is what one in a flow leaves: the space's
            // lock is taken again, and the store holds whole batches.
            let due = AssertUnwindSafe(|| due(&space, around, times));
            match std::panic::catch_unwind(due) {
                Ok(None) => continue,
                Ok(Some((changed, until))) => (Some(changed), turned, until),
                // Nothing is read until the next is due: what panicked may
                // be the reading.
                Err(_) => {
                    let found = Passed {
                        stopped: Some(panic()),
                        failures: vec![panic()],
                        ..Passed::default()
                    };
                    ended(&space, Ok(found.stopped.as_ref()));
                    keep(&space, &found);
                    let (number, next) = times.turn(|times| (false, times.next));
                    (None, times.past(number), next.unwrap_or(Duration::MAX))
                }
            }
        };
        let woken = pin!(async {
            let changed = async {
                match changed {
                    Some(changed) => drop(changed.await),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = changed => {}
                _ = turned => {}
            }
        });
        around.wait(woken, until);
    }
}

fn panic() -> Error {
    failed("the pass panicked")
}

/// What is due done, and then none; else what the thread waits for, and
/// until when.
fn due(
    space: &Personal<Own>,
    around: &dyn Around,
    times: &Watch<Times>,
) -> Option<(Changed, Duration)> {
    let said = space.said.number();
    let status = space.status();
    let version = status.as_ref().map_or(said, |status| status.version);
    if space.behind() {
        if let Err(error) = space.follow_behind() {
            ended(space, Err(&error));
        }
        return None;
    }
    let (ticks, now) = (around.ticks(), around.now());
    let (_, left) = times.turn(|times| {
        if !space.grouped() {
            (times.next, times.turns, times.failed) = (None, None, 0);
            return (false, None);
        }
        times.next.get_or_insert_with(|| ticks + around.draw(EVERY));
        // One whose time came stands until a pass answers it.
        if times.turns.is_none_or(|turns| turns > now) {
            times.turns = status.as_ref().ok().and_then(|status| status.turns);
        }
        (false, times.left(ticks, now))
    });
    if left == Some(Duration::ZERO) {
        if let (false, Err(refused)) = begin(space) {
            // Told to stop as it waited for the space.
            ended(space, Err(&refused));
        }
        if space
            .status()
            .is_ok_and(|status| status.under_way.is_none())
        {
            space.host.rest();
        }
        return None;
    }
    let until = left.map_or(Duration::MAX, |left| ticks + left);
    Some((space.changed(version), until))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    /// Nothing is due with no space; a turn of the status brings a pass
    /// forward, a minute after the last at the soonest; a pass told to stop
    /// is made again in a minute and is no failure.
    #[test]
    fn a_pass_is_due_at_its_period_or_a_turn() {
        let mut times = Times {
            turns: Some(5),
            ..Times::default()
        };
        assert_eq!(times.left(MINUTE, 10), None);
        let mean = |mean| mean;
        times.passed(MINUTE, Some(true), mean);
        assert_eq!(times.left(MINUTE, 10), Some(EVERY));
        times.turns = Some(300_010);
        assert_eq!(times.left(MINUTE, 10), Some(MINUTE * 5));
        assert_eq!(times.left(MINUTE * 2, 300_010), Some(Duration::ZERO));
        times.turns = Some(20);
        assert_eq!(times.left(MINUTE, 10), Some(MINUTE));
        times.passed(MINUTE, Some(false), mean);
        times.passed(MINUTE, None, mean);
        assert_eq!(times.left(MINUTE, 10), Some(MINUTE));
        times.passed(MINUTE, Some(false), mean);
        assert_eq!(times.left(MINUTE, 10), Some(MINUTE * 2));
    }
}
