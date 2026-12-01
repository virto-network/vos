//! Peers without an address, on localhost: a node that takes no
//! connection dials its peers and is written to on its own connections.

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use vnet::quic::{Config, Quic};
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

/// A NAT between a node and the node it dials: it forwards what the
/// dialer sends to its front port on to `to`, from a back port, and what
/// comes back to the back port on to the dialer. [`Nat::rebind`] moves to
/// a new back port, as a NAT that gives the dialer a new mapping.
struct Nat {
    front: SocketAddr,
    back: Arc<Mutex<UdpSocket>>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Nat {
    fn new(to: SocketAddr) -> Self {
        let tick = Some(Duration::from_millis(10));
        let front = UdpSocket::bind(any_port()).unwrap();
        front.set_read_timeout(tick).unwrap();
        let back = Arc::new(Mutex::new(Self::port(tick)));
        let stop = Arc::new(AtomicBool::new(false));
        let dialer = Arc::new(Mutex::new(None::<SocketAddr>));
        let outward = {
            let (front, back, stop, dialer) = (
                front.try_clone().unwrap(),
                Arc::clone(&back),
                Arc::clone(&stop),
                Arc::clone(&dialer),
            );
            std::thread::spawn(move || {
                let mut buffer = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    if let Ok((length, from)) = front.recv_from(&mut buffer) {
                        *dialer.lock().unwrap() = Some(from);
                        let back = back.lock().unwrap().try_clone().unwrap();
                        let _ = back.send_to(&buffer[..length], to);
                    }
                }
            })
        };
        let inward = {
            let (front, back, stop) = (
                front.try_clone().unwrap(),
                Arc::clone(&back),
                Arc::clone(&stop),
            );
            std::thread::spawn(move || {
                let mut buffer = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    let back = back.lock().unwrap().try_clone().unwrap();
                    if let Ok(length) = back.recv(&mut buffer)
                        && let Some(dialer) = *dialer.lock().unwrap()
                    {
                        let _ = front.send_to(&buffer[..length], dialer);
                    }
                }
            })
        };
        Self {
            front: front.local_addr().unwrap(),
            back,
            stop,
            threads: vec![outward, inward],
        }
    }

    fn port(tick: Option<Duration>) -> UdpSocket {
        let port = UdpSocket::bind(any_port()).unwrap();
        port.set_read_timeout(tick).unwrap();
        port
    }

    /// A new mapping: what the old back port is sent is lost.
    fn rebind(&self) {
        *self.back.lock().unwrap() = Self::port(Some(Duration::from_millis(10)));
    }
}

impl Drop for Nat {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Node 2 behind a NAT dials node 1, whose connections may migrate or
/// not; frames go both ways, then the NAT gives node 2 a new mapping.
/// Whether node 2's next frame reaches node 1 within `wait`, and node 1's
/// node 2.
async fn after_a_rebinding(migration: bool, wait: Duration) -> (bool, bool) {
    let (a, a_arrivals) = Quic::bind(Config {
        migration,
        ..config(1)
    })
    .unwrap();
    a.set_peers(vec![unaddressed(2)]);
    let nat = Nat::new(a.local_addr());
    let (b, b_arrivals) = Quic::bind(dialer(2)).unwrap();
    b.set_peers(vec![peer_at(1, nat.front)]);
    send(&b, key(1), CONSENSUS, 1, b"before".to_vec()).await;
    assert_eq!(next(a_arrivals.queue(CONSENSUS)).await.frame, b"before");
    send(&a, key(2), CONSENSUS, 1, b"before".to_vec()).await;
    assert_eq!(next(b_arrivals.queue(CONSENSUS)).await.frame, b"before");
    nat.rebind();
    send(&b, key(1), CONSENSUS, 1, b"after".to_vec()).await;
    let to_1 = within(wait, a_arrivals.queue(CONSENSUS).recv()).await;
    send(&a, key(2), CONSENSUS, 1, b"after".to_vec()).await;
    let to_2 = within(wait, b_arrivals.queue(CONSENSUS).recv()).await;
    let arrived = |incoming: Option<Result<vnet::Incoming, _>>| {
        incoming.is_some_and(|incoming| incoming.is_ok_and(|incoming| incoming.frame == b"after"))
    };
    (arrived(to_1), arrived(to_2))
}

/// A NAT's new mapping costs a node that migrates a path validation, not
/// the connection: frames go on both ways at once, far within the idle
/// time a redial would wait for. The dialer cannot tell its mapping
/// changed, so it redials only once its connection closes.
#[test]
fn a_rebinding_peer_s_connection_migrates() {
    let (to_1, to_2) = smol::block_on(after_a_rebinding(true, Duration::from_secs(3)));
    assert!(to_1, "node 2's frame was lost to its new mapping");
    assert!(to_2, "node 1's frame was lost to node 2's new mapping");
}

/// Without migration, the same rebinding cuts the peer off until its
/// connection idles out.
#[test]
fn without_migration_a_rebinding_peer_is_cut_off() {
    let (to_1, _) = smol::block_on(after_a_rebinding(false, Duration::from_secs(2)));
    assert!(
        !to_1,
        "a connection moved to a new address without migration"
    );
}
