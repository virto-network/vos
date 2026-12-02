//! The network between nodes as the node configures vnet: its classes of
//! traffic, the peers' protocol (the node API's is [`vos_api::ALPN`]),
//! and its peers by node number.
//!
//! A class is its index in [`classes`]' table, the byte that opens each
//! stream. vnet names a peer by its key, and the space maps each node's
//! number to its key: a frame from a key the space does not hold is from
//! no node of it.

use std::collections::HashMap;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use vnet::{Class, ClassSpec, Classes, Network, NodeKey, Refused, Streams};
use vos_wire::peer::NodeNumber;

/// The peers' protocol, its ALPN name.
pub const PEER_ALPN: &[u8] = b"vos/1";

/// Pair heartbeats, sent ahead of every other class.
pub const LIVENESS: Class = Class(0);
/// Consensus messages, a stream per id.
pub const CONSENSUS: Class = Class(1);
/// Client requests forwarded, and messages between agents, a stream per
/// id, so a session's pipelined requests keep their order.
pub const REQUESTS: Class = Class(2);
/// Blobs and snapshot chunks, a stream per frame.
pub const BULK: Class = Class(3);

/// The classes, in table order.
pub const ALL: [Class; 4] = [LIVENESS, CONSENSUS, REQUESTS, BULK];

/// The most bytes a heartbeat frame holds.
pub const LIVENESS_FRAME: usize = 64 << 10;
/// The most bytes a consensus frame holds: an append, entries up to
/// vraft's 1 MiB append cap or one larger entry alone, with their
/// envelope. A work result of 64 KiB or more travels as a blob, so this
/// leaves room to spare.
pub const CONSENSUS_FRAME: usize = 5 << 20;
/// The most bytes a request frame holds.
pub const REQUESTS_FRAME: usize = 1 << 20;
/// The most bytes a bulk frame holds: a 64 MiB program, with its header.
pub const BULK_FRAME: usize = (64 << 20) + (64 << 10);

/// The default heartbeat interval, the age of a heartbeat a hub's nodes
/// drop (a hub connects at once, so none waits for a connection).
pub const HEARTBEAT: Duration = Duration::from_millis(500);

/// The table of the node's classes: priority by class (Liveness first,
/// Bulk last), each with its frame bound. A heartbeat that waited longer
/// than `heartbeat`, the node's interval, for a connection is dropped: the
/// next round says more.
pub fn classes(heartbeat: Duration) -> Classes {
    let spec = |priority, max_frame, arrivals, streams, max_age| ClassSpec {
        priority,
        max_frame,
        arrivals,
        streams,
        max_age,
    };
    Classes::new([
        spec(3, LIVENESS_FRAME, 1024, Streams::PerId, Some(heartbeat)),
        spec(2, CONSENSUS_FRAME, 1024, Streams::PerId, None),
        spec(1, REQUESTS_FRAME, 1024, Streams::PerId, None),
        spec(0, BULK_FRAME, 16, Streams::PerFrame, None),
    ])
    .expect("the node's classes")
}

/// A class's name, as the captures key it.
pub fn name(class: Class) -> &'static str {
    match class {
        LIVENESS => "Liveness",
        CONSENSUS => "Consensus",
        REQUESTS => "Requests",
        BULK => "Bulk",
        _ => "unknown",
    }
}

/// Peers by number, over a network that names them by key.
pub(crate) struct Numbered {
    network: Arc<dyn Network>,
    keys: HashMap<NodeNumber, NodeKey>,
    numbers: HashMap<NodeKey, NodeNumber>,
    /// After the network: fields drop in order, so the network is let go
    /// before its driver's thread is joined.
    _driving: Driving,
}

/// The thread polling a network's driver, joined when dropped: the driver
/// ends once its network is gone, and over QUIC lets its socket go only
/// then, so a node restarted on the same port finds it free. The join
/// holds whichever thread drops it for up to vnet's 100 ms of closing.
pub(crate) struct Driving(Option<JoinHandle<()>>);

impl Driving {
    /// `thread`, polling the driver; or none, for a network that has no
    /// driver of its own.
    pub(crate) fn new(thread: Option<JoinHandle<()>>) -> Self {
        Self(thread)
    }
}

impl Drop for Driving {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

impl Numbered {
    /// `network`, its driver run by `driving`, to the `nodes`, each a
    /// number and its key. Every other handle on `network` must be gone
    /// by the time this one is dropped: joining its driver waits for it.
    pub(crate) fn new(
        network: Arc<dyn Network>,
        driving: Driving,
        nodes: impl IntoIterator<Item = (NodeNumber, NodeKey)>,
    ) -> Self {
        let keys: HashMap<NodeNumber, NodeKey> = nodes.into_iter().collect();
        let numbers = keys.iter().map(|(number, key)| (*key, *number)).collect();
        Self {
            network,
            keys,
            numbers,
            _driving: driving,
        }
    }

    /// Queue `frame` for node `to`, as [`Network::send`]: refused as
    /// unknown when the space has no node `to`.
    pub(crate) fn send(
        &self,
        to: NodeNumber,
        class: Class,
        id: u64,
        frame: Vec<u8>,
    ) -> Result<(), Refused> {
        let key = self.keys.get(&to).ok_or(Refused::UnknownPeer)?;
        self.network.send(*key, class, id, frame)
    }

    /// Resolves once node `to` can likely take another frame of `class`;
    /// at once when the space has no node `to`.
    pub(crate) async fn ready(&self, to: NodeNumber, class: Class) {
        if let Some(key) = self.keys.get(&to) {
            self.network.ready(*key, class).await;
        }
    }

    /// The number of the node whose key is `key`.
    pub(crate) fn number(&self, key: &NodeKey) -> Option<NodeNumber> {
        self.numbers.get(key).copied()
    }

    /// The classes the network sends.
    pub(crate) fn classes(&self) -> Classes {
        self.network.classes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A frame's sender is the node whose key it came from, and none for a
    /// key the space does not hold: no node speaks as another without its
    /// key. A frame to a number the space does not hold is refused.
    #[test]
    fn a_peer_is_the_node_its_key_names() {
        let hub = vnet::memory::Hub::new(1, classes(HEARTBEAT));
        let (inbox, _arrivals) = vnet::arrivals(&hub.classes());
        let endpoint = hub.join([1; 32], inbox);
        let peers = Numbered::new(
            Arc::new(endpoint),
            Driving::new(None),
            [(1, [1; 32]), (2, [2; 32])],
        );
        assert_eq!(peers.number(&[2; 32]), Some(2));
        assert_eq!(peers.number(&[1; 32]), Some(1));
        assert_eq!(peers.number(&[3; 32]), None);
        assert_eq!(
            peers.send(3, REQUESTS, 0, vec![1]),
            Err(Refused::UnknownPeer)
        );
    }

    #[test]
    fn the_classes_are_the_wires() {
        let classes = classes(HEARTBEAT);
        assert_eq!(classes.len(), ALL.len());
        for (at, class) in ALL.into_iter().enumerate() {
            assert_eq!(usize::from(class), at);
        }
        let spec = |priority, max_frame, arrivals, streams, max_age| ClassSpec {
            priority,
            max_frame,
            arrivals,
            streams,
            max_age,
        };
        let expected = [
            spec(3, 64 << 10, 1024, Streams::PerId, Some(HEARTBEAT)),
            spec(2, 5 << 20, 1024, Streams::PerId, None),
            spec(1, 1 << 20, 1024, Streams::PerId, None),
            spec(0, (64 << 20) + (64 << 10), 16, Streams::PerFrame, None),
        ];
        for (class, expected) in ALL.into_iter().zip(expected) {
            assert_eq!(classes.get(class), Some(&expected));
        }
    }
}
