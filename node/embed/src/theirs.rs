//! What is the app's own: its files, and what they fail with.

use std::ops::{Deref, DerefMut};

/// A value of a type of the app's. Its drop may do anything, close the device
/// or wait for one of its operations among it, so it is dropped on a thread
/// of its own, never on one an operation runs on.
pub(crate) struct Theirs<T: Send + 'static>(Option<T>);

const HELD: &str = "held until it is taken or dropped";

impl<T: Send + 'static> Theirs<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }

    /// The value, for the app.
    pub(crate) fn take(mut self) -> T {
        self.0.take().expect(HELD)
    }
}

impl<T: Send + 'static> Deref for Theirs<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_ref().expect(HELD)
    }
}

impl<T: Send + 'static> DerefMut for Theirs<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect(HELD)
    }
}

impl<T: Send + 'static> Drop for Theirs<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take() {
            smol::unblock(move || drop(value)).detach();
        }
    }
}
