//! The network between nodes as the node configures vnet: its classes of
//! traffic, the domain its endpoints' keys are derived under, the peers'
//! protocol (the node API's name is [`vos_api::ALPN`]), and its peers by
//! node number.
//!
//! A class is its index in [`classes`]' table, the byte that opens each
//! stream. vnet names a peer by its key, and the space maps each node's
//! number to its key: a frame from a key the space does not hold is from
//! no node of it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use vnet::quic::Protocol;
use vnet::{Class, ClassSpec, Classes, Network, NodeKey, Refused, Streams};
use vos_wire::peer::NodeNumber;

/// The peers' protocol.
pub const PEER_ALPN: &[u8] = b"vos/1";
/// What both endpoints' stateless-reset keys and connection-id marks are
/// derived under, before each key's label and the protocol's name.
pub const DOMAIN: &[u8] = b"vos/net/";

/// The peers' endpoint's protocol.
pub fn peer_protocol() -> Protocol {
    Protocol {
        alpn: PEER_ALPN.to_vec(),
        domain: DOMAIN.to_vec(),
    }
}

/// The node API's endpoint's protocol.
pub fn api_protocol() -> Protocol {
    Protocol {
        alpn: vos_api::ALPN.to_vec(),
        domain: DOMAIN.to_vec(),
    }
}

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
}

impl Numbered {
    /// `network` to the `nodes`, each a number and its key.
    pub(crate) fn new(
        network: Arc<dyn Network>,
        nodes: impl IntoIterator<Item = (NodeNumber, NodeKey)>,
    ) -> Self {
        let keys: HashMap<NodeNumber, NodeKey> = nodes.into_iter().collect();
        let numbers = keys.iter().map(|(number, key)| (*key, *number)).collect();
        Self {
            network,
            keys,
            numbers,
        }
    }

    /// Queue `frame` for node `to`, as [`Network::send`]: refused as
    /// unknown when the space has no node `to`.
    pub(crate) fn send(
        &self,
        to: NodeNumber,
        class: Class,
        stream: u64,
        frame: Vec<u8>,
    ) -> Result<(), Refused> {
        let key = self.keys.get(&to).ok_or(Refused::UnknownPeer)?;
        self.network.send(*key, class, stream, frame)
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

    /// The stateless reset a sans-I/O endpoint of `config` sends for a
    /// short-header packet to the connection id `id`, which it holds no
    /// connection of: its token, the reset's last 16 bytes; none when the
    /// id does not carry the endpoint's mark.
    fn reset(config: quinn_proto::EndpointConfig, id: &[u8]) -> Option<Vec<u8>> {
        let mut endpoint = quinn_proto::Endpoint::new(Arc::new(config), None, false, Some([0; 32]));
        let mut packet = vec![0x40];
        packet.extend_from_slice(id);
        packet.resize(64, 0xaa);
        let mut buf = Vec::new();
        let event = endpoint.handle(
            std::time::Instant::now(),
            "127.0.0.1:9".parse().unwrap(),
            None,
            None,
            bytes::BytesMut::from(&packet[..]),
            &mut buf,
        );
        match event {
            Some(quinn_proto::DatagramEvent::Response(transmit)) => {
                Some(buf[transmit.size - 16..transmit.size].to_vec())
            }
            _ => None,
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Both endpoints' keys, pinned: a connection id marked under
    /// `vos/net/connection-ids/v2/` and the protocol's name is the
    /// endpoint's, and its reset token is keyed under
    /// `vos/net/stateless-reset/v2/` and the name, so a restarted node
    /// resets its last run's connections whichever build ran it. Known
    /// answers for the secret `[7; 32]` and an id's random half `01..08`.
    #[test]
    fn the_endpoints_keys_are_pinned() {
        let secret = [7; 32];
        for (protocol, id, token) in [
            (
                peer_protocol(),
                "0102030405060708278adf024d28f723",
                "8c3d42ae1bc50d49e55691289c6a4f2c",
            ),
            (
                api_protocol(),
                "01020304050607082a6653c68ce77a61",
                "9b574677749e706ff88349e1fb0d36f7",
            ),
        ] {
            let config = || vnet::quic::endpoint_config(&secret, &protocol);
            assert_eq!(reset(config(), &hex(id)), Some(hex(token)));
            let mut unmarked = hex(id);
            unmarked[15] ^= 1;
            assert_eq!(reset(config(), &unmarked), None);
        }
    }

    /// A frame's sender is the node whose key it came from, and none for a
    /// key the space does not hold: no node speaks as another without its
    /// key. A frame to a number the space does not hold is refused.
    #[test]
    fn a_peer_is_the_node_its_key_names() {
        let hub = vnet::memory::Hub::new(1, classes(HEARTBEAT));
        let (endpoint, _arrivals) = hub.join([1; 32]);
        let peers = Numbered::new(Arc::new(endpoint), [(1, [1; 32]), (2, [2; 32])]);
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
