//! What a test waits for: something to hold within a time, or to go on
//! holding through one. The waits for something are [watched](crate::watch).

use std::time::{Duration, Instant};

use crate::watch;

/// Whether `done` holds within `within`, checking every 5 ms, the wait
/// [watched](crate::watch) by where it was called from.
#[track_caller]
pub fn poll(within: Duration, done: impl FnMut() -> bool) -> bool {
    polled(
        &format!("a poll at {}", std::panic::Location::caller()),
        within,
        done,
    )
}

/// [`poll`], the wait watched as one for `what`.
fn polled(what: &str, within: Duration, mut done: impl FnMut() -> bool) -> bool {
    let _watched = watch::waiting(what, within);
    let until = Instant::now() + within;
    loop {
        if done() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait until `done`, checking every 5 ms, for at most `within`.
#[track_caller]
pub fn wait_until(what: &str, within: Duration, done: impl FnMut() -> bool) {
    let at = std::panic::Location::caller();
    assert!(
        polled(&format!("{what} at {at}"), within, done),
        "timed out: {what}"
    );
}

/// `holds` throughout `during`, checked every 50 ms from the start: a wait
/// in which nothing may happen, its invariant checked all along rather than
/// only at its end.
#[track_caller]
pub fn stays(what: &str, during: Duration, mut holds: impl FnMut() -> bool) {
    let at = std::panic::Location::caller();
    let until = Instant::now() + during;
    loop {
        assert!(holds(), "{what} at {at}: no longer holds");
        if Instant::now() >= until {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
