//! A space's nodes on one in-process hub, by node number: the hub names
//! each endpoint by its key, and the space maps each number to its key.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vnet::memory::{Endpoint, Hub};
use vnet::{Arrivals, Class, Classes, NodeKey};
use vos_node::Space;
use vos_wire::peer::NodeNumber;

/// What sees every frame the hub is sent to a node of the space, by node
/// number: from (none for a key the space does not hold), to, its class
/// and its bytes.
pub type Tap = Arc<dyn Fn(Option<NodeNumber>, NodeNumber, Class, &[u8]) + Send + Sync>;

/// Every frame between the nodes, by its destination and its class's name.
pub type Frames = Arc<Mutex<BTreeMap<(NodeNumber, String), Vec<u8>>>>;

/// A hub between a space's nodes, each named by its number.
#[derive(Clone)]
pub struct Numbered {
    hub: Hub,
    keys: Vec<(NodeNumber, NodeKey)>,
}

impl Numbered {
    /// A hub of the node's classes between `space`'s nodes, its losses
    /// following `seed`.
    pub fn new(seed: u64, space: &Space) -> Self {
        Self {
            hub: Hub::new(seed, vos_node::net::classes(vos_node::net::HEARTBEAT)),
            keys: space
                .nodes()
                .iter()
                .map(|node| (node.number, node.key))
                .collect(),
        }
    }

    /// The hub itself, as a node's configuration takes it.
    pub fn hub(&self) -> &Hub {
        &self.hub
    }

    /// Node `number`'s key.
    ///
    /// # Panics
    ///
    /// If the space has no node `number`.
    pub fn key(&self, number: NodeNumber) -> NodeKey {
        self.keys
            .iter()
            .find(|(at, _)| *at == number)
            .map(|(_, key)| *key)
            .unwrap_or_else(|| panic!("no node {number} in the space"))
    }

    /// The number of the node whose key is `key`.
    pub fn number(&self, key: &NodeKey) -> Option<NodeNumber> {
        self.keys
            .iter()
            .find(|(_, at)| at == key)
            .map(|(number, _)| *number)
    }

    /// Join as node `number`, replacing the endpoint it joined with before.
    pub fn join(&self, number: NodeNumber) -> (Endpoint, Arrivals) {
        let (inbox, arrivals) = vnet::arrivals(&self.hub.classes());
        (self.hub.join(self.key(number), inbox), arrivals)
    }

    /// Lose every frame between `a` and `b`, both ways.
    pub fn partition(&self, a: NodeNumber, b: NodeNumber) {
        self.hub.partition(self.key(a), self.key(b));
    }

    /// Lose every frame to and from `node`.
    pub fn isolate(&self, node: NodeNumber) {
        self.hub.isolate(self.key(node));
    }

    /// Lose nothing more.
    pub fn heal(&self) {
        self.hub.heal();
    }

    /// Lose every frame of `class` from `from` to `to`.
    pub fn cut_class(&self, from: NodeNumber, to: NodeNumber, class: Class) {
        self.hub.cut_class(self.key(from), self.key(to), class);
    }

    /// Lose `per_million` of every million frames between `a` and `b`,
    /// both ways, at random.
    pub fn set_link_loss(&self, a: NodeNumber, b: NodeNumber, per_million: u32) {
        self.hub
            .set_link_loss(self.key(a), self.key(b), per_million);
    }

    /// The frames of `class` sent through the hub so far, lost or not.
    pub fn sent(&self, class: Class) -> u64 {
        self.hub.sent(class)
    }

    /// Lose `per_million` of every million frames, at random.
    pub fn set_loss(&self, per_million: u32) {
        self.hub.set_loss(per_million);
    }

    /// Deliver every frame `delay` after it was sent.
    pub fn set_delay(&self, delay: Duration) {
        self.hub.set_delay(delay);
    }

    /// Replace the classes' definitions, as [`Hub::set_classes`].
    pub fn set_classes(&self, classes: Classes) {
        self.hub.set_classes(classes);
    }

    /// Every frame sent from now on to the space's nodes, lost or not, kept
    /// by its destination and class. It takes the hub's one
    /// [tap](Self::tap): a later one ends it.
    pub fn frames(&self) -> Frames {
        let frames = Frames::default();
        let framed = Arc::clone(&frames);
        self.tap(Arc::new(move |_, to, class, frame| {
            framed
                .lock()
                .unwrap()
                .entry((to, vos_node::net::name(class).to_owned()))
                .or_default()
                .extend_from_slice(frame);
        }));
        frames
    }

    /// Show every frame sent from now on to the space's nodes to `tap`,
    /// lost or not, in place of the tap before it.
    pub fn tap(&self, tap: Tap) {
        let keys = self.keys.clone();
        let number = move |key: &NodeKey| {
            keys.iter()
                .find(|(_, at)| at == key)
                .map(|(number, _)| *number)
        };
        self.hub.tap(Arc::new(move |from, to, class, frame| {
            if let Some(to) = number(&to) {
                tap(number(&from), to, class, frame);
            }
        }));
    }
}
