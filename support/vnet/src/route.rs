//! One network over several: each peer reached through the one that
//! lists it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use crate::{Class, Classes, Network, NodeKey, Refused};

/// A [`Network`] that sends to each peer through the network routed to
/// it, for a node whose peers are reached by several (some over QUIC,
/// some over byte streams). The networks share one table of classes and
/// deliver into one set of arrival queues, each handed a clone of its
/// sending half ([`arrivals`](crate::arrivals)): the node has one
/// consumer, and one budget of frames waiting for it from every peer.
pub struct Router {
    classes: Classes,
    routes: RwLock<HashMap<NodeKey, Arc<dyn Network>>>,
}

impl Router {
    /// A router of the networks of `classes`, with no route yet.
    pub fn new(classes: Classes) -> Self {
        Self {
            classes,
            routes: RwLock::default(),
        }
    }

    /// Send to each key through its network, in place of every route
    /// before. Of a key routed twice, the last counts.
    pub fn set_routes(&self, routes: impl IntoIterator<Item = (NodeKey, Arc<dyn Network>)>) {
        *self.routes.write().expect("the routes") = routes.into_iter().collect();
    }

    fn route(&self, to: &NodeKey) -> Option<Arc<dyn Network>> {
        self.routes.read().expect("the routes").get(to).cloned()
    }
}

impl Network for Router {
    /// Through `to`'s network; [`Refused::UnknownPeer`] for a key with no
    /// route.
    fn send(&self, to: NodeKey, class: Class, stream: u64, frame: Vec<u8>) -> Result<(), Refused> {
        self.route(&to)
            .ok_or(Refused::UnknownPeer)?
            .send(to, class, stream, frame)
    }

    /// As `to`'s network says; at once for a key with no route.
    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let network = self.route(&to);
        Box::pin(async move {
            if let Some(network) = network {
                network.ready(to, class).await;
            }
        })
    }

    fn classes(&self) -> Classes {
        self.classes.clone()
    }
}
