#![doc = include_str!("../README.md")]

use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use smol::future::FutureExt;

mod budget;
mod deliver;
pub mod duplex;
mod executor;
pub mod memory;
pub mod quic;
mod route;
mod tls;

use budget::{Budgets, FRAME_COST, Hold};
pub use deliver::{Inbox, arrivals};
pub use executor::{Driver, Runner, Spawner};
pub use route::Router;
pub use tls::{pkcs8, public_key, spki};

/// A node's ed25519 public key.
pub type NodeKey = [u8; 32];

/// A class of traffic: its index in the [`Classes`] table. It travels as
/// the byte that opens each stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Class(pub u8);

impl From<Class> for usize {
    fn from(class: Class) -> Self {
        usize::from(class.0)
    }
}

/// The most classes a table holds.
pub const MAX_CLASSES: usize = 16;

/// How a class's frames take streams over QUIC. Over byte streams a
/// class is one stream per peer whichever it is, and only the send queue
/// it gives differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Streams {
    /// A long-lived stream per id, so a stream's frames keep their order.
    /// A peer's send queue of the class holds four of its largest frames.
    PerId,
    /// A stream per frame. A peer's send queue of the class holds one of
    /// its largest frames, and a connection has four of its frames in
    /// flight at once.
    PerFrame,
}

/// A class of traffic as the caller defines it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassSpec {
    /// Over QUIC, a stream of a higher priority is sent first. Over byte
    /// streams, how classes share what carries them is the carrier's.
    pub priority: i32,
    /// The most bytes a frame may hold, checked on send, and on receipt
    /// before anything is allocated. A frame's length travels as a `u32`,
    /// so a bound above it is taken as `u32::MAX`.
    pub max_frame: usize,
    /// The frames its arrival queue holds before a stream's reader waits
    /// for the consumer (and the sender, for flow control).
    pub arrivals: usize,
    pub streams: Streams,
    /// A frame that has waited in its peer's send queue longer than this
    /// when the connection takes it is dropped: for frames that say
    /// something only while they are fresh. A live connection takes each
    /// frame at once, so the age counts only a wait for a connection (a
    /// dial, a backoff, a redial); a frame the connection holds is not
    /// aged. Over byte streams a class's frames are taken one at a time,
    /// so the age also counts the wait behind the class's earlier frames.
    /// `None` keeps every frame, however late; a zero age drops
    /// every frame that waited at all.
    pub max_age: Option<Duration>,
}

/// The caller's table of classes: class `n` is its `n`th entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classes(Arc<[ClassSpec]>);

/// The most frames a class's arrival queue may hold, which is allocated
/// when the queue is made.
pub const MAX_ARRIVALS: usize = 1 << 20;

/// Why a table of classes was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidClasses {
    /// No class, or more than [`MAX_CLASSES`].
    Count(usize),
    /// A class whose frames may hold no byte.
    NoFrame(Class),
    /// A class whose arrival queue holds no frame, or more than
    /// [`MAX_ARRIVALS`].
    NoArrival(Class),
}

impl std::fmt::Display for InvalidClasses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Count(count) => write!(f, "{count} classes, not 1 to {MAX_CLASSES}"),
            Self::NoFrame(Class(class)) => write!(f, "class {class}'s frame bound is 0"),
            Self::NoArrival(Class(class)) => write!(
                f,
                "class {class}'s arrival queue holds no frame, or more than {MAX_ARRIVALS}"
            ),
        }
    }
}

impl std::error::Error for InvalidClasses {}

impl Classes {
    /// A table of `classes`, refused if it would take no frame of some
    /// class.
    pub fn new(classes: impl Into<Vec<ClassSpec>>) -> Result<Self, InvalidClasses> {
        let classes: Vec<ClassSpec> = classes.into();
        if classes.is_empty() || classes.len() > MAX_CLASSES {
            return Err(InvalidClasses::Count(classes.len()));
        }
        for (class, spec) in (0..).map(Class).zip(&classes) {
            if spec.max_frame == 0 {
                return Err(InvalidClasses::NoFrame(class));
            }
            if spec.arrivals == 0 || spec.arrivals > MAX_ARRIVALS {
                return Err(InvalidClasses::NoArrival(class));
            }
        }
        Ok(Self(classes.into()))
    }

    pub fn get(&self, class: Class) -> Option<&ClassSpec> {
        self.0.get(usize::from(class))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Never: a table holds one class at least.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each class with its definition.
    pub fn iter(&self) -> impl Iterator<Item = (Class, &ClassSpec)> {
        (0..).map(Class).zip(self.0.iter())
    }

    /// The bound on a frame of `class`, which the table holds.
    pub(crate) fn max_frame(&self, class: Class) -> usize {
        self.0[usize::from(class)].max_frame.min(u32::MAX as usize)
    }

    /// The budget of frames of `class` queued for one peer: four of its
    /// largest frames' worth, or one for a class of streams per frame.
    pub(crate) fn queue(&self, class: Class) -> usize {
        let frames = match self.0[usize::from(class)].streams {
            Streams::PerFrame => 1,
            Streams::PerId => 4,
        };
        self.max_frame(class).saturating_mul(frames)
    }

    /// `frames` of each class's largest frames, with what each costs
    /// beyond its bytes.
    fn frames(&self, frames: usize) -> Vec<usize> {
        self.iter()
            .map(|(class, _)| {
                self.max_frame(class)
                    .saturating_add(FRAME_COST)
                    .saturating_mul(frames)
            })
            .collect()
    }
}

/// A frame that arrived. It holds its place in its class's arrival
/// budget until it is dropped.
pub struct Incoming {
    /// The authenticated key it came from.
    pub from: NodeKey,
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

/// Why a frame was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// The peer's queue is full: wait for [`Network::ready`], or drop.
    Full,
    /// No configured peer has that key.
    UnknownPeer,
    /// The table has no such class.
    UnknownClass,
    /// The frame is larger than its class allows.
    TooLarge,
    /// The link to the peer is down for good: over QUIC, its address cannot
    /// be dialed, or neither this node nor the peer has an address the
    /// other can reach; over byte streams, this node dials the peer and has
    /// nothing to dial with; or, to a peer it would dial, the network's
    /// [`Driver`] is gone.
    Closed,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Full => "the peer's queue of the class is full",
            Self::UnknownPeer => "no listed peer has the key",
            Self::UnknownClass => "no such class",
            Self::TooLarge => "a frame over its class's bound",
            Self::Closed => "the link to the peer is down for good",
        })
    }
}

impl std::error::Error for Refused {}

/// The network between this node and its peers, as a node sends on it.
pub trait Network: Send + Sync + 'static {
    /// Queue `frame` for `to` under `id` in `class`: frames of one id keep
    /// their order where the network says so. Never blocks: it refuses,
    /// and the caller decides whether to drop or retry.
    fn send(&self, to: NodeKey, class: Class, id: u64, frame: Vec<u8>) -> Result<(), Refused>;

    /// Resolves once `to` can likely take another frame of `class`.
    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Whether `peer` is one of its listed peers: what a [`Router`] sends
    /// by.
    fn lists(&self, peer: &NodeKey) -> bool;

    /// The classes it sends.
    fn classes(&self) -> Classes;
}

/// The configured peers' keys: what an accepting side takes.
pub(crate) type Table = Arc<std::sync::RwLock<std::collections::HashSet<NodeKey>>>;

/// A frame on its way, holding its bytes in its peer's queue until it is
/// written or lost.
pub(crate) struct Outgoing {
    pub(crate) class: Class,
    pub(crate) id: u64,
    pub(crate) frame: Vec<u8>,
    pub(crate) _held: Hold,
    pub(crate) queued: Instant,
}

/// `future`'s output, unless `limit` passes first.
pub(crate) async fn within<T>(limit: Duration, future: impl IntoFuture<Output = T>) -> Option<T> {
    async { Some(future.await) }
        .or(async {
            smol::Timer::after(limit).await;
            None
        })
        .await
}

/// `key`'s first bytes, in hex, to name a peer in a log.
pub(crate) fn short(key: &NodeKey) -> String {
    key[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ClassSpec {
        ClassSpec {
            priority: 0,
            max_frame: 1,
            arrivals: 1,
            streams: Streams::PerId,
            max_age: None,
        }
    }

    #[test]
    fn a_table_that_takes_no_frame_of_a_class_is_refused() {
        assert_eq!(Classes::new([]), Err(InvalidClasses::Count(0)));
        assert_eq!(
            Classes::new([spec(); MAX_CLASSES + 1]),
            Err(InvalidClasses::Count(MAX_CLASSES + 1))
        );
        let no_frame = ClassSpec {
            max_frame: 0,
            ..spec()
        };
        assert_eq!(
            Classes::new([spec(), no_frame]),
            Err(InvalidClasses::NoFrame(Class(1)))
        );
        let no_arrival = ClassSpec {
            arrivals: 0,
            ..spec()
        };
        assert_eq!(
            Classes::new([no_arrival]),
            Err(InvalidClasses::NoArrival(Class(0)))
        );
        let too_many = ClassSpec {
            arrivals: MAX_ARRIVALS + 1,
            ..spec()
        };
        assert_eq!(
            Classes::new([too_many]),
            Err(InvalidClasses::NoArrival(Class(0)))
        );
        let classes = Classes::new([spec(); MAX_CLASSES]).unwrap();
        assert_eq!(classes.len(), MAX_CLASSES);
        assert!(classes.get(Class(MAX_CLASSES as u8)).is_none());
    }

    #[test]
    fn a_frame_bound_is_at_most_a_u32() {
        let classes = Classes::new([ClassSpec {
            max_frame: usize::MAX,
            ..spec()
        }])
        .unwrap();
        assert_eq!(classes.max_frame(Class(0)), u32::MAX as usize);
    }
}
