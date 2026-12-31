//! The handle of an operation: a future of any runtime, or a wait.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use smol::future::{block_on, or};

use crate::Error;

/// An operation under way, and what it comes to: `.await` it, on any
/// runtime, or [`wait`](Self::wait) for it.
///
/// **The operation starts when its method is called, and goes on to its end
/// whatever becomes of the handle.** Dropped, or left after
/// [`wait_for`](Self::wait_for) or a runtime's timeout, the operation keeps
/// its place among the agent's: do not make it again. What it came to is then
/// not read.
///
/// Every error arrives here, those known before anything is sent among them.
#[must_use = "the operation goes on without it, and an error it ends with is not seen"]
pub struct Pending<T>(Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>);

impl<T: 'static> Pending<T> {
    pub(crate) fn new(future: impl Future<Output = Result<T, Error>> + Send + 'static) -> Self {
        Self(Box::pin(future))
    }

    /// This, with what it gives made by `then`, which whoever reads it runs.
    pub(crate) fn then<U: 'static>(
        self,
        then: impl FnOnce(T) -> Result<U, Error> + Send + 'static,
    ) -> Pending<U> {
        Pending::new(async move { then(self.await?) })
    }

    /// What the operation comes to, blocking the calling thread until then.
    pub fn wait(self) -> Result<T, Error> {
        block_on(self)
    }

    /// What the operation came to, blocking the calling thread for `long` at
    /// most: none while it goes on, for the handle to be waited for again.
    /// Once it gave the end, the handle is used up, and waiting for it again
    /// panics, as awaiting it does. Async code uses its runtime's timeout.
    pub fn wait_for(&mut self, long: Duration) -> Result<Option<T>, Error> {
        block_on(or(async { self.await.map(Some) }, async {
            smol::Timer::after(long).await;
            Ok(None)
        }))
    }
}

impl<T> Future for Pending<T> {
    type Output = Result<T, Error>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.as_mut().poll(context)
    }
}

impl<T> fmt::Debug for Pending<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pending")
    }
}
