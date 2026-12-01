//! A node whose peers are on several networks, sending through a router
//! and taking every arrival from one set of queues.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vnet::memory::Hub;
use vnet::quic::Quic;
use vnet::{Network, NodeKey, Refused, Router};

/// Node 1 reaches node 2 over QUIC and node 3 through a hub, both
/// delivering into one set of arrival queues, and sends through a router.
struct Mixed {
    router: Router,
    arrivals: vnet::Arrivals,
    _quic: Arc<Quic>,
    b: (Quic, vnet::Arrivals),
    c: (vnet::memory::Endpoint, vnet::Arrivals),
}

fn mixed() -> Mixed {
    let (deliver, arrivals) = vnet::arrivals(&classes());
    let quic = Arc::new(Quic::bind(config(1), deliver.clone()).unwrap());
    let b = quic_of(2);
    quic.set_peers(vec![peer_of(&b.0)]);
    b.0.set_peers(vec![peer_of(&quic)]);
    let hub = Hub::new(1, classes());
    let hubbed = Arc::new(hub.join(key(1), deliver));
    let (c_deliver, c_arrivals) = vnet::arrivals(&classes());
    let c = hub.join(key(3), c_deliver);
    hubbed.set_peers(vec![unaddressed(3)]);
    c.set_peers(vec![unaddressed(1)]);
    let router = Router::new(classes());
    let routes: [(NodeKey, Arc<dyn Network>); 2] =
        [(key(2), quic.clone()), (key(3), hubbed.clone())];
    router.set_routes(routes);
    Mixed {
        router,
        arrivals,
        _quic: quic,
        b,
        c: (c, c_arrivals),
    }
}

fn quic_of(number: u8) -> (Quic, vnet::Arrivals) {
    quic(config(number)).unwrap()
}

#[test]
fn a_router_sends_through_each_peer_s_network_and_one_consumer_takes_both() {
    smol::block_on(async {
        let node = mixed();
        for (to, frame) in [(2, b"to 2"), (3, b"to 3")] {
            send(&node.router, key(to), CONSENSUS, 5, frame.to_vec()).await;
        }
        assert_eq!(next(node.b.1.queue(CONSENSUS)).await.frame, b"to 2");
        assert_eq!(next(node.c.1.queue(CONSENSUS)).await.frame, b"to 3");
        send(&node.b.0, key(1), CONSENSUS, 6, b"from 2".to_vec()).await;
        send(&node.c.0, key(1), CONSENSUS, 6, b"from 3".to_vec()).await;
        let mut arrived: Vec<_> = Vec::new();
        for _ in 0..2 {
            let incoming = next(node.arrivals.queue(CONSENSUS)).await;
            arrived.push((incoming.from, incoming.frame));
        }
        arrived.sort();
        let mut expected = vec![(key(2), b"from 2".to_vec()), (key(3), b"from 3".to_vec())];
        expected.sort();
        assert_eq!(arrived, expected);
        assert_eq!(
            node.router.send(key(9), CONSENSUS, 0, Vec::new()),
            Err(Refused::UnknownPeer)
        );
        // A key with no route is never waited for.
        assert!(
            within(Duration::from_secs(5), node.router.ready(key(9), CONSENSUS))
                .await
                .is_some()
        );
    });
}

/// The bytes waiting for the consumer are one budget for both networks:
/// frames over QUIC that fill it hold off a frame through the hub.
#[test]
fn the_networks_share_one_budget_of_arrivals() {
    smol::block_on(async {
        let node = mixed();
        let queue = node.arrivals.queue(REQUESTS);
        // Four of the class's largest frames fill its budget.
        let large = vec![7u8; MAX_FRAME[2]];
        for _ in 0..4 {
            send(&node.b.0, key(1), REQUESTS, 1, large.clone()).await;
        }
        within(Duration::from_secs(30), async {
            while queue.len() < 4 {
                smol::Timer::after(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("four frames over QUIC within 30 s");
        assert_eq!(
            node.c.0.send(key(1), REQUESTS, 2, b"small".to_vec()),
            Err(Refused::Full)
        );
        drop(next(queue).await);
        node.c
            .0
            .send(key(1), REQUESTS, 2, b"small".to_vec())
            .expect("room once the consumer took a frame");
    });
}
