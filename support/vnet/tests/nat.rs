//! Peers without an address, on localhost: a node that takes no
//! connection dials its peers and is written to on its own connections.

mod common;

use std::time::Duration;

use common::*;
use vnet::quic::Quic;
use vnet::{Network, Refused};

/// A node that takes no connection, and one that does and lists it
/// without an address, exchange frames on every class, both ways, on the
/// connection the first dials, which it makes with nothing to send.
#[test]
fn a_peer_without_an_address_is_answered_on_its_own_connection() {
    smol::block_on(async {
        let (a, a_arrivals) = bind(1);
        a.set_peers(vec![unaddressed(2)]);
        // Queued before node 2 exists: it waits for node 2's connection.
        send(&a, key(2), CONSENSUS, 1, b"early".to_vec()).await;
        let (b, b_arrivals) = Quic::bind(dialer(2)).unwrap();
        b.set_peers(vec![peer_of(&a)]);
        assert_eq!(next(b_arrivals.queue(CONSENSUS)).await.frame, b"early");
        for class in ALL {
            send(&a, key(2), class, 7, format!("{class:?} to 2").into_bytes()).await;
            send(&b, key(1), class, 7, format!("{class:?} to 1").into_bytes()).await;
        }
        for class in ALL {
            let to_2 = next(b_arrivals.queue(class)).await;
            assert_eq!((to_2.from, to_2.stream), (key(1), 7));
            assert_eq!(to_2.frame, format!("{class:?} to 2").into_bytes());
            let to_1 = next(a_arrivals.queue(class)).await;
            assert_eq!((to_1.from, to_1.stream), (key(2), 7));
            assert_eq!(to_1.frame, format!("{class:?} to 1").into_bytes());
        }
    });
}

/// Neither side has an address the other can reach: the link is down for
/// good, so a send is refused at once and `ready` does not wait.
#[test]
fn a_peer_neither_side_can_reach_is_closed() {
    smol::block_on(async {
        let (b, _b_arrivals) = Quic::bind(dialer(2)).unwrap();
        b.set_peers(vec![unaddressed(1)]);
        assert_eq!(
            b.send(key(1), CONSENSUS, 1, b"hello".to_vec()),
            Err(Refused::Closed)
        );
        let ready = within(Duration::from_secs(1), b.ready(key(1), CONSENSUS)).await;
        assert!(ready.is_some(), "ready waited on a closed link");
        assert_eq!(
            b.send(key(1), CONSENSUS, 1, b"again".to_vec()),
            Err(Refused::Closed)
        );
    });
}
