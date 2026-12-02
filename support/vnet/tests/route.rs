//! A node whose peers are on two networks, one over QUIC and one over byte
//! streams, sending through a router and taking every arrival from one set
//! of queues.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vnet::quic::Quic;
use vnet::stream::Stream;
use vnet::{Arrivals, Network, NodeKey, Refused, Router};

/// Node 1 reaches node 2 over QUIC and takes the streams node 3 dials,
/// both delivering into one set of arrival queues, and sends through a
/// router.
struct Mixed {
    router: Router,
    arrivals: Arrivals,
    b: (Quic, Arrivals),
    c: (StreamNode, Arrivals),
    _streams: StreamNode,
}

fn mixed() -> Mixed {
    let (deliver, arrivals) = vnet::arrivals(&classes());
    let over_quic = Arc::new(Quic::bind(config(1), deliver.clone()).unwrap());
    let b = quic(config(2)).unwrap();
    over_quic.set_peers(vec![peer_of(&b.0)]);
    b.0.set_peers(vec![peer_of(&over_quic)]);
    let streams = StreamNode::start(
        vnet::stream::Config {
            peers: vec![streamed(3, false)],
            ..vnet::stream::Config::new(secret(1), ALPN.to_vec(), classes(), None)
        },
        deliver,
    );
    let tcp = Arc::new(Tcp::default());
    tcp.set(key(1), streams.address);
    let c = stream_node(3, classes(), vec![streamed(1, true)], Some(tcp));
    let router = Router::new(classes());
    let to_streams: Arc<Stream> = Arc::clone(&streams.node);
    let routes: [(NodeKey, Arc<dyn Network>); 2] = [(key(2), over_quic), (key(3), to_streams)];
    router.set_routes(routes);
    Mixed {
        router,
        arrivals,
        b,
        c,
        _streams: streams,
    }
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
        send(&*node.c.0, key(1), CONSENSUS, 6, b"from 3".to_vec()).await;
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
/// frames over QUIC that fill it hold off a frame over a byte stream,
/// which arrives in the same queue once the consumer takes one.
#[test]
fn the_networks_share_one_budget_of_arrivals() {
    smol::block_on(async {
        let node = mixed();
        let queue = node.arrivals.queue(REQUESTS);
        // The class's stream is up before the budget fills.
        send(&*node.c.0, key(1), REQUESTS, 0, b"up".to_vec()).await;
        assert_eq!(next(queue).await.from, key(3));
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
        node.c
            .0
            .send(key(1), REQUESTS, 2, b"small".to_vec())
            .unwrap();
        smol::Timer::after(Duration::from_secs(1)).await;
        assert_eq!(queue.len(), 4, "a frame past the budget was queued");
        drop(next(queue).await);
        let mut arrived = next(queue).await;
        while arrived.from != key(3) {
            arrived = next(queue).await;
        }
        assert_eq!(arrived.frame, b"small");
    });
}
