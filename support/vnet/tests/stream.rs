//! Nodes over byte streams: TCP on localhost, one side dialing, the other
//! handed the streams.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use vnet::stream::{self, Stream};
use vnet::{Network, Refused};

/// Node 1 takes the streams node 3 dials to it.
fn pair() -> (
    (StreamNode, vnet::Arrivals),
    (StreamNode, vnet::Arrivals),
    Arc<Tcp>,
) {
    let tcp = Arc::new(Tcp::default());
    let a = stream_node(1, classes(), vec![streamed(3, false)], None);
    tcp.set(key(1), a.0.address);
    let c = stream_node(
        3,
        classes(),
        vec![streamed(1, true)],
        Some(Arc::clone(&tcp)),
    );
    (a, c, tcp)
}

#[test]
fn every_class_goes_both_ways_on_the_streams_the_dialer_opens() {
    smol::block_on(async {
        let ((a, a_arrivals), (c, c_arrivals), tcp) = pair();
        for class in ALL {
            let id = u64::from(class.0) * 10;
            send(
                &*c,
                key(1),
                class,
                id,
                format!("{class:?} to 1").into_bytes(),
            )
            .await;
            send(
                &*a,
                key(3),
                class,
                id,
                format!("{class:?} to 3").into_bytes(),
            )
            .await;
        }
        for (arrivals, to, from) in [(&a_arrivals, 1, 3), (&c_arrivals, 3, 1)] {
            for class in ALL {
                let incoming = next(arrivals.queue(class)).await;
                assert_eq!(incoming.from, key(from));
                assert_eq!(incoming.stream, u64::from(class.0) * 10);
                assert_eq!(incoming.frame, format!("{class:?} to {to}").into_bytes());
            }
        }
        // A frame of many pieces, both ways.
        let large: Vec<u8> = (0..MAX_FRAME[2]).map(|i| i as u8).collect();
        send(&*c, key(1), REQUESTS, 1, large.clone()).await;
        send(&*a, key(3), REQUESTS, 1, large.clone()).await;
        assert_eq!(next(a_arrivals.queue(REQUESTS)).await.frame, large);
        assert_eq!(next(c_arrivals.queue(REQUESTS)).await.frame, large);
        // One stream per class, which both sides write on (a loaded host
        // may time a handshake out and dial one again).
        assert!((ALL.len()..=2 * ALL.len()).contains(&tcp.dials()));
    });
}

#[test]
fn frames_keep_their_order_within_a_class() {
    smol::block_on(async {
        let ((_a, a_arrivals), (c, _), _) = pair();
        const FRAMES: u32 = 2000;
        for i in 0..FRAMES {
            let id = u64::from(i % 3);
            send(&*c, key(1), CONSENSUS, id, i.to_be_bytes().to_vec()).await;
        }
        for i in 0..FRAMES {
            let incoming = next(a_arrivals.queue(CONSENSUS)).await;
            assert_eq!(incoming.frame, i.to_be_bytes().to_vec());
        }
    });
}

/// Each side takes only the keys it configured: the accepting side, a
/// configured peer's; the dialing side, the one it dialed. A dialer
/// refused backs off rather than dialing again at once.
#[test]
fn a_key_not_configured_is_refused_on_either_side() {
    smol::block_on(async {
        let tcp = Arc::new(Tcp::default());
        // Node 1 lists node 4, not node 3.
        let (a, a_arrivals) = stream_node(1, classes(), vec![streamed(4, false)], None);
        tcp.set(key(1), a.address);
        let (c, _) = stream_node(
            3,
            classes(),
            vec![streamed(1, true)],
            Some(Arc::clone(&tcp)),
        );
        c.send(key(1), CONSENSUS, 0, b"unlisted".to_vec()).unwrap();
        assert!(silent(&a_arrivals, Duration::from_secs(3)).await);
        // Spinning would have dialed hundreds of times; a backoff doubling
        // from 50 ms dials each class's stream about 7 times in 3 s.
        assert!(tcp.dials() <= ALL.len() * 10, "{} dials", tcp.dials());

        // Node 5 dials node 1 and reaches node 2, which lists it: node 5
        // finds a key other than the one it dials.
        let (b, b_arrivals) = stream_node(2, classes(), vec![streamed(5, false)], None);
        let wrong = Arc::new(Tcp::default());
        wrong.set(key(1), b.address);
        let (e, _) = stream_node(5, classes(), vec![streamed(1, true)], Some(wrong));
        e.send(key(1), CONSENSUS, 0, b"misdirected".to_vec())
            .unwrap();
        assert!(silent(&b_arrivals, Duration::from_secs(2)).await);
    });
}

#[test]
fn a_peer_restarted_on_either_side_is_reached_again() {
    smol::block_on(async {
        let ((a, a_arrivals), (c, c_arrivals), tcp) = pair();
        resend(
            &*c,
            key(1),
            CONSENSUS,
            b"before",
            a_arrivals.queue(CONSENSUS),
        )
        .await;
        // The accepting side restarts elsewhere: the dialer's streams end,
        // and it dials the new run.
        drop((a, a_arrivals));
        let (a, a_arrivals) = stream_node(1, classes(), vec![streamed(3, false)], None);
        tcp.set(key(1), a.address);
        let arrived = resend(
            &*c,
            key(1),
            CONSENSUS,
            b"to the new run",
            a_arrivals.queue(CONSENSUS),
        );
        assert_eq!(arrived.await.from, key(3));
        resend(
            &*a,
            key(3),
            CONSENSUS,
            b"from the new run",
            c_arrivals.queue(CONSENSUS),
        )
        .await;
        // The dialing side restarts: its new streams take the old ones'
        // places.
        drop((c, c_arrivals));
        let (c, c_arrivals) = stream_node(3, classes(), vec![streamed(1, true)], Some(tcp));
        resend(
            &*a,
            key(3),
            CONSENSUS,
            b"to the new dialer",
            c_arrivals.queue(CONSENSUS),
        )
        .await;
        resend(
            &*c,
            key(1),
            CONSENSUS,
            b"from the new dialer",
            a_arrivals.queue(CONSENSUS),
        )
        .await;
    });
}

/// A frame over its class's bound on the receiving side ends the stream
/// before it is read; the dialer's next stream carries what follows.
#[test]
fn an_oversized_frame_ends_its_stream_and_is_not_delivered() {
    smol::block_on(async {
        let tcp = Arc::new(Tcp::default());
        let mut smaller = MAX_FRAME;
        smaller[1] = 1024;
        let (a, a_arrivals) = stream_node(1, with_frames(smaller), vec![streamed(3, false)], None);
        tcp.set(key(1), a.address);
        let (c, _) = stream_node(
            3,
            classes(),
            vec![streamed(1, true)],
            Some(Arc::clone(&tcp)),
        );
        resend(
            &*c,
            key(1),
            CONSENSUS,
            b"first",
            a_arrivals.queue(CONSENSUS),
        )
        .await;
        let dials = tcp.dials();
        c.send(key(1), CONSENSUS, 0, vec![7; 2048]).unwrap();
        let next = resend(
            &*c,
            key(1),
            CONSENSUS,
            b"after",
            a_arrivals.queue(CONSENSUS),
        );
        assert_eq!(next.await.frame, b"after");
        assert!(tcp.dials() > dials, "the stream was not dialed again");
        // Every frame that came is a small one.
        while let Ok(incoming) = a_arrivals.queue(CONSENSUS).try_recv() {
            assert!(incoming.frame.len() < 1024);
        }
        assert_eq!(
            a.send(key(3), CONSENSUS, 0, vec![0; 1025]),
            Err(Refused::TooLarge)
        );
    });
}

#[test]
fn a_removed_peer_loses_its_streams() {
    smol::block_on(async {
        let ((a, a_arrivals), (c, _), _) = pair();
        resend(
            &*c,
            key(1),
            CONSENSUS,
            b"listed",
            a_arrivals.queue(CONSENSUS),
        )
        .await;
        a.set_peers(Vec::new());
        assert_eq!(
            a.send(key(3), CONSENSUS, 0, b"gone".to_vec()),
            Err(Refused::UnknownPeer)
        );
        for _ in 0..5 {
            let _ = c.send(key(1), CONSENSUS, 0, b"unlisted".to_vec());
            smol::Timer::after(Duration::from_millis(100)).await;
        }
        assert!(silent(&a_arrivals, Duration::from_secs(1)).await);
    });
}

/// A peer this node dials, with nothing to dial with, is down for good;
/// a peer that dials it waits for its streams.
#[test]
fn a_peer_with_no_way_to_it_is_closed() {
    let (deliver, _arrivals) = vnet::arrivals(&classes());
    let config = stream::Config {
        peers: vec![streamed(2, true), streamed(3, false)],
        ..stream::Config::new(secret(1), ALPN.to_vec(), classes(), None)
    };
    let (node, driver) = Stream::new(config, deliver).unwrap();
    assert_eq!(
        node.send(key(2), CONSENSUS, 0, Vec::new()),
        Err(Refused::Closed)
    );
    assert_eq!(node.send(key(3), CONSENSUS, 0, Vec::new()), Ok(()));
    assert_eq!(
        node.send(key(9), CONSENSUS, 0, Vec::new()),
        Err(Refused::UnknownPeer)
    );
    // Its driver ends with it.
    drop(node);
    assert!(smol::block_on(within(Duration::from_secs(5), driver)).is_some());
    let (elsewhere, _arrivals) = vnet::arrivals(&with_frames([1; 4]));
    let refused = Stream::new(
        stream::Config::new(secret(1), ALPN.to_vec(), classes(), None),
        elsewhere,
    );
    assert_eq!(
        refused.err().map(|error| error.kind()),
        Some(std::io::ErrorKind::InvalidInput)
    );
}

/// A peer that does not take a stream (here, one that dials the node
/// itself) sends nothing back, and the dialer writes none of its queue
/// to it: the frames wait, and go once the peer takes the stream.
#[test]
fn a_stream_not_taken_takes_none_of_the_queue() {
    smol::block_on(async {
        let tcp = Arc::new(Tcp::default());
        let (a, a_arrivals) = stream_node(1, classes(), vec![streamed(3, true)], None);
        tcp.set(key(1), a.address);
        let (c, _) = stream_node(
            3,
            classes(),
            vec![streamed(1, true)],
            Some(Arc::clone(&tcp)),
        );
        for i in 0..3u8 {
            c.send(key(1), CONSENSUS, 0, vec![i]).unwrap();
        }
        assert!(silent(&a_arrivals, Duration::from_secs(2)).await);
        assert!(
            tcp.dials() > ALL.len(),
            "the refused streams were not dialed again"
        );
        a.set_peers(vec![streamed(3, false)]);
        for i in 0..3u8 {
            assert_eq!(next(a_arrivals.queue(CONSENSUS)).await.frame, vec![i]);
        }
    });
}
