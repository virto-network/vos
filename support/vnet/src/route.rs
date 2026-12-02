//! One network over several: each peer reached through the first that
//! lists it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::{Class, Classes, Network, NodeKey, Refused};

/// A [`Network`] that sends to each peer through the first of its networks
/// that lists the peer, for a node whose peers are reached by several (some
/// over QUIC, some over byte streams). The networks share one table of
/// classes and deliver into one set of arrival queues, each handed a clone
/// of its [`Inbox`](crate::Inbox): the node has one consumer, and one
/// budget of frames waiting for it from every peer. A peer is listed, and
/// moved from one network to another, by each network's own `set_peers`.
pub struct Router {
    networks: Vec<Arc<dyn Network>>,
}

impl Router {
    /// A router of `networks`, the first that lists a peer reaching it.
    ///
    /// # Panics
    ///
    /// With no network, or networks of different tables of classes.
    pub fn new(networks: Vec<Arc<dyn Network>>) -> Self {
        let classes = networks.first().expect("a network to route to").classes();
        assert!(
            networks.iter().all(|network| network.classes() == classes),
            "networks of one table of classes"
        );
        Self { networks }
    }

    fn route(&self, to: &NodeKey) -> Option<&Arc<dyn Network>> {
        self.networks.iter().find(|network| network.lists(to))
    }
}

impl Network for Router {
    /// Through the first network that lists `to`; [`Refused::UnknownPeer`]
    /// if none does.
    fn send(&self, to: NodeKey, class: Class, id: u64, frame: Vec<u8>) -> Result<(), Refused> {
        self.route(&to)
            .ok_or(Refused::UnknownPeer)?
            .send(to, class, id, frame)
    }

    /// As the network that lists `to` says; at once if none does.
    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        match self.route(&to) {
            Some(network) => network.ready(to, class),
            None => Box::pin(std::future::ready(())),
        }
    }

    fn lists(&self, peer: &NodeKey) -> bool {
        self.route(peer).is_some()
    }

    /// The first network's, which every one's were at `new`.
    fn classes(&self) -> Classes {
        self.networks[0].classes()
    }
}
