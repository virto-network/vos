#![doc = include_str!("../README.md")]

use std::collections::HashMap;
use std::future::{Future, IntoFuture};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use smol::future::FutureExt;

mod arrivals;
mod budget;
mod class;
pub mod duplex;
mod executor;
pub mod memory;
mod queue;
pub mod quic;
mod route;
mod tls;

pub use arrivals::{Arrivals, Inbox, Incoming, arrivals};
use budget::Budgets;
pub use class::{Class, ClassSpec, Classes, InvalidClasses, MAX_ARRIVALS, MAX_CLASSES, Streams};
pub use executor::{Driver, Runner, Spawner};
pub use route::Router;
pub use tls::{pkcs8, public_key, spki};

/// A node's ed25519 public key.
pub type NodeKey = [u8; 32];

/// Why a frame was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// The peer's queue is full: wait for [`Network::ready`], or drop.
    Full,
    /// No listed peer has that key.
    UnknownPeer,
    /// The table has no such class.
    UnknownClass,
    /// The frame is larger than its class allows.
    TooLarge,
    /// The link to the peer is down for good: over QUIC, its address cannot
    /// be dialed, or neither this node nor the peer has an address the
    /// other can reach; over byte streams, this node dials the peer and has
    /// nothing to dial with; or the network's [`Driver`] is gone (to a
    /// byte-stream peer that dials this node, its queue fills instead).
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

/// `peers` by key, of a key listed twice the last, and this node's own
/// left out.
pub(crate) fn listed<P>(
    own: NodeKey,
    peers: Vec<P>,
    key: impl Fn(&P) -> NodeKey,
) -> HashMap<NodeKey, P> {
    peers
        .into_iter()
        .map(|peer| (key(&peer), peer))
        .filter(|(key, _)| *key != own)
        .collect()
}
