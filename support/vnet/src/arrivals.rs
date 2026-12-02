//! The arrival queues, each bounded in frames and in bytes, made by the
//! caller and filled, through their sending half, by the networks it is
//! handed to; and the frames they hold.

use std::sync::Arc;

use smol::future::FutureExt;

use crate::budget::{Budgets, Hold};
use crate::{Class, Classes, NodeKey};

/// The sending half of [`Arrivals`], which a network delivers its
/// arrivals through, and whose table of classes it sends. Clones share
/// the queues and their budgets, so networks handed clones of one fill
/// the same queues.
#[derive(Clone)]
pub struct Inbox {
    classes: Classes,
    queues: Box<[smol::channel::Sender<Incoming>]>,
    waiting: Arc<Budgets>,
}

/// The bytes each class's arrival queue holds, from every peer: this many
/// of its largest frames.
const WAITING: usize = 4;

/// The bytes of each class's frames one peer may have a node assemble at
/// once, before they are read: this many of its largest frames (1 MiB
/// at least).
pub(crate) const ASSEMBLING: usize = 4;

/// Arrival queues for the classes of `classes`: each holds its class's
/// bound in frames and, from every peer of every network that fills it,
/// the bytes of four of its largest frames (1 MiB at least), a frame
/// counting until the consumer drops it. A network fills them through the
/// [`Inbox`] it is handed, and sends the classes of its table. They close
/// once every inbox is dropped: with the networks they were handed to,
/// unless the caller keeps a clone.
pub fn arrivals(classes: &Classes) -> (Inbox, Arrivals) {
    let (queues, receivers) = classes
        .iter()
        .map(|(_, spec)| smol::channel::bounded(spec.arrivals))
        .unzip::<_, _, Vec<_>, Vec<_>>();
    (
        Inbox {
            classes: classes.clone(),
            queues: queues.into(),
            waiting: Budgets::new(classes, WAITING),
        },
        Arrivals {
            queues: receivers.into(),
        },
    )
}

impl Inbox {
    /// The table of classes the queues were made for.
    pub(crate) fn classes(&self) -> &Classes {
        &self.classes
    }

    /// Hand an arrival over, waiting while its class's queue is full.
    /// `class` is one of the table's.
    pub(crate) async fn deliver(&self, class: Class, mut incoming: Incoming) -> bool {
        let queue = &self.queues[usize::from(class)];
        let bytes = incoming.frame.len();
        let held = async { Some(self.waiting.hold(class, bytes).await) }.or(async {
            // The consumer is gone: nothing it would read is held.
            queue.closed().await;
            None
        });
        incoming.held = held.await;
        queue.send(incoming).await.is_ok()
    }

    /// Hand an arrival over now, or give it back while its class's queue
    /// is full. One for a consumer that is gone, or of a class these
    /// queues do not hold, is lost.
    pub(crate) fn try_deliver(&self, class: Class, mut incoming: Incoming) -> Result<(), Incoming> {
        let Some(queue) = self.queues.get(usize::from(class)) else {
            return Ok(());
        };
        if queue.is_closed() {
            return Ok(());
        }
        let Some(held) = self.waiting.try_hold(class, incoming.frame.len()) else {
            return Err(incoming);
        };
        incoming.held = Some(held);
        queue.try_send(incoming).or_else(|error| {
            if queue.is_closed() {
                return Ok(());
            }
            let mut incoming = error.into_inner();
            // Let go, so a retry does not hold its bytes twice.
            incoming.held = None;
            Err(incoming)
        })
    }

    /// Whether a frame of `class` would be taken now, or dropped because
    /// the consumer is gone or the class is not one of these queues':
    /// either way, not a wait.
    pub(crate) fn has_room(&self, class: Class) -> bool {
        let Some(queue) = self.queues.get(usize::from(class)) else {
            return true;
        };
        queue.is_closed() || (!queue.is_full() && self.waiting.has_room(class))
    }
}

/// A frame that arrived. It holds its place in its class's arrival
/// budget until it is dropped.
pub struct Incoming {
    /// The authenticated key it came from.
    pub from: NodeKey,
    /// The id it was sent under.
    pub id: u64,
    pub frame: Vec<u8>,
    held: Option<Hold>,
}

impl Incoming {
    pub(crate) fn new(from: NodeKey, id: u64, frame: Vec<u8>) -> Self {
        Self {
            from,
            id,
            frame,
            held: None,
        }
    }
}

impl std::fmt::Debug for Incoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Incoming")
            .field("from", &self.from)
            .field("id", &self.id)
            .field("frame", &self.frame)
            .finish_non_exhaustive()
    }
}

/// Arrivals, a queue per class, which the consumer drains in an order of
/// its own (so a backlog of one class need never sit ahead of another).
/// Each queue is bounded in frames and in bytes; a frame counts against
/// the bytes until the consumer drops it.
pub struct Arrivals {
    queues: Box<[smol::channel::Receiver<Incoming>]>,
}

impl Arrivals {
    /// The queue of `class`.
    ///
    /// # Panics
    ///
    /// If the table has no class `class`.
    pub fn queue(&self, class: Class) -> &smol::channel::Receiver<Incoming> {
        &self.queues[usize::from(class)]
    }
}
