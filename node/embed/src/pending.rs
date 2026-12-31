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
/// It gives its end once: waited for or awaited after that, it gives
/// [`Error::Given`].
///
/// It is `Send` and not `Sync`: a value that holds one goes to another thread,
/// and is shared between threads behind a `Mutex`.
#[must_use = "the operation goes on without it, and an error it ends with is not seen"]
pub struct Pending<T>(Option<Under<T>>);

/// The operation under way: none once its end was given.
type Under<T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>;

impl<T: 'static> Pending<T> {
    pub(crate) fn new(future: impl Future<Output = Result<T, Error>> + Send + 'static) -> Self {
        Self(Some(Box::pin(future)))
    }

    /// This, with what it gives made by `then`, which whoever reads it runs.
    pub(crate) fn then<U: 'static>(
        self,
        then: impl FnOnce(T) -> Result<U, Error> + Send + 'static,
    ) -> Pending<U> {
        Pending::new(async move { then(self.await?) })
    }

    /// What the operation comes to, blocking the calling thread until then: in
    /// async code, `.await` it.
    pub fn wait(self) -> Result<T, Error> {
        block_on(self)
    }

    /// What the operation came to, blocking the calling thread for `long` at
    /// most: none while it goes on, for the handle to be waited for again.
    /// Async code uses its runtime's timeout.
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
        let Some(under) = &mut self.0 else {
            return Poll::Ready(Err(Error::Given));
        };
        let end = under.as_mut().poll(context);
        if end.is_ready() {
            self.0 = None;
        }
        end
    }
}

impl<T> fmt::Debug for Pending<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pending")
    }
}
