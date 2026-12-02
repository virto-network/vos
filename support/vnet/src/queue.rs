//! A peer's send queue, under a budget per class: what both networks'
//! `send` and `ready` stand on.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use crate::budget::{Budgets, Hold};
use crate::{Class, Classes, Refused};

/// A frame on its way, holding its bytes in its peer's queue until it is
/// written or lost.
pub(crate) struct Outgoing {
    pub(crate) class: Class,
    pub(crate) id: u64,
    pub(crate) frame: Vec<u8>,
    pub(crate) _held: Hold,
    pub(crate) queued: Instant,
}

/// A peer's queued frames: one channel for every class, or one for each,
/// and the bytes they hold under the class's budget.
pub(crate) struct Queue {
    frames: Box<[smol::channel::Sender<Outgoing>]>,
    queued: Arc<Budgets>,
}

impl Queue {
    /// A queue of `channels` channels (one, or one for each class), with
    /// their receiving ends.
    pub(crate) fn new(
        classes: &Classes,
        channels: usize,
    ) -> (Self, Vec<smol::channel::Receiver<Outgoing>>) {
        let (frames, receivers): (Vec<_>, Vec<_>) =
            (0..channels).map(|_| smol::channel::unbounded()).unzip();
        let budgets = classes
            .iter()
            .map(|(class, _)| classes.queue(class))
            .collect();
        let queue = Self {
            frames: frames.into(),
            queued: Budgets::with(budgets),
        };
        (queue, receivers)
    }

    /// Queue `frame`, a frame of one of the table's classes within its
    /// bound, unless the class is over its budget, or its channel is gone.
    pub(crate) fn send(&self, class: Class, id: u64, frame: Vec<u8>) -> Result<(), Refused> {
        let held = self
            .queued
            .try_hold(class, frame.len())
            .ok_or(Refused::Full)?;
        let outgoing = Outgoing {
            class,
            id,
            frame,
            _held: held,
            queued: Instant::now(),
        };
        let channel = match &*self.frames {
            [every] => every,
            each => &each[usize::from(class)],
        };
        channel.try_send(outgoing).map_err(|_| Refused::Closed)
    }
}

/// Resolves once `queue` has room for `class`; at once without a queue,
/// or for a class off the table.
pub(crate) fn ready(
    queue: Option<&Queue>,
    class: Class,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
    let queued = queue
        .map(|queue| Arc::clone(&queue.queued))
        .filter(|queued| queued.holds(class));
    Box::pin(async move {
        if let Some(queued) = queued {
            queued.room(class).await;
        }
    })
}
