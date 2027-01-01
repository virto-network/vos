//! How a flow is told to stop: one signal its loops, its waits, its
//! requests and its proof of work all look at ([`Stop`]), and the source it
//! comes from ([`Stops`]).
//!
//! Telling to stop is a count moved on, not a flag set: what began before is
//! told, what begins after is not, and nothing has to be cleared between the
//! two.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use super::Error;
use super::watch::{Past, Watch, wait};

/// Where flows are told to stop.
pub(super) struct Stops(Arc<Watch<()>>);

impl Stops {
    pub(super) fn new() -> Self {
        Self(Watch::new(()))
    }

    /// Everything begun before now told to stop.
    pub(super) fn stop(&self) {
        self.0.turn(|()| (true, ()));
    }

    /// The signal of what begins now.
    pub(super) fn begin(&self) -> Stop {
        Stop(vec![(Arc::clone(&self.0), self.0.number())])
    }
}

/// `done` as a flow told to stop answers it: what a stop brings about (a
/// prompt not asked or dismissed, a request or a proof given up) is the
/// stop's, [`Error::Stopped`]; a result, or any other failure, stands.
pub(super) fn ended<T>(stop: &Stop, done: Result<T, Error>) -> Result<T, Error> {
    done.map_err(|error| match error {
        Error::Declined
        | Error::KitNotWritten
        | Error::Source(_)
        | Error::Unreachable(_)
        | Error::Prove(_)
            if stop.is_stopped() =>
        {
            Error::Stopped
        }
        error => error,
    })
}

/// Whether a flow was told to stop: what its host's requests and its user's
/// prompts end early on. It is the flow's alone, taken as it began
/// ([`Personal::stop`](super::Personal::stop)).
#[derive(Clone)]
pub struct Stop(Vec<(Arc<Watch<()>>, u64)>);

impl Stop {
    /// One that is never told: of what no flow runs.
    pub fn never() -> Self {
        Self(Vec::new())
    }

    /// Told when this is, or `other`.
    pub(super) fn or(&self, other: &Self) -> Self {
        Self(self.0.iter().chain(&other.0).cloned().collect())
    }

    pub fn is_stopped(&self) -> bool {
        self.0.iter().any(|(told, begun)| told.number() != *begun)
    }

    /// Done once it is told to stop: a future of any runtime, which a host's
    /// request is raced with.
    pub fn stopped(&self) -> Stopped {
        Stopped(
            self.0
                .iter()
                .map(|(told, begun)| told.past(*begun))
                .collect(),
        )
    }

    /// The calling thread blocked for `long`, less if it is told to stop:
    /// whether it was.
    pub fn wait(&self, long: Duration) -> bool {
        wait(self.stopped(), long).is_some()
    }

    /// [`Error::Stopped`] once told to stop.
    pub(super) fn check(&self) -> Result<(), Error> {
        if self.is_stopped() {
            return Err(Error::Stopped);
        }
        Ok(())
    }

    /// A flow's wait of `long` between two reads, cut short.
    pub(super) fn sleep(&self, long: Duration) -> Result<(), Error> {
        if self.wait(long) {
            return Err(Error::Stopped);
        }
        Ok(())
    }

    /// Why a request failed: the flow was told to stop, or nothing
    /// answered, for `why`.
    pub(super) fn unanswered(&self, why: String) -> Error {
        if self.is_stopped() {
            Error::Stopped
        } else {
            Error::Unreachable(why)
        }
    }
}

/// The wait of [`Stop::stopped`].
#[must_use = "it waits only while it is awaited"]
pub struct Stopped(Vec<Past<()>>);

impl Future for Stopped {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        for past in &mut self.0 {
            if Pin::new(past).poll(context).is_ready() {
                return Poll::Ready(());
            }
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What began before a stop is told, what begins after it is not, and a
    /// signal of two sources is told by either.
    #[test]
    fn a_stop_tells_what_began_before_it() {
        let (flows, kit) = (Stops::new(), Stops::new());
        let before = flows.begin();
        let either = before.or(&kit.begin());
        assert_eq!(before.check(), Ok(()));
        kit.stop();
        assert!(either.is_stopped() && !before.is_stopped());
        flows.stop();
        assert_eq!(before.check(), Err(Error::Stopped));
        assert_eq!(flows.begin().check(), Ok(()));
        assert!(!Stop::never().is_stopped());
    }

    /// A wait ends as it is told, and only then.
    #[test]
    fn a_wait_is_cut_short() {
        let (flows, other) = (Stops::new(), Stops::new());
        let stop = other.begin().or(&flows.begin());
        assert!(!stop.wait(Duration::from_millis(1)));
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| stop.sleep(Duration::MAX));
            flows.stop();
            assert_eq!(waiting.join().unwrap(), Err(Error::Stopped));
        });
    }
}
