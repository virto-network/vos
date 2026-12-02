//! What the tests share.

#![allow(dead_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use smol::future::FutureExt;
use vnet::duplex::{self, Dial, Dialing, Duplex, Stream};
use vnet::quic::{Config, Peer, Quic};
use vnet::{
    Arrivals, Class, ClassSpec, Classes, Inbox, Incoming, Network, NodeKey, Refused, Streams,
    public_key,
};

/// The tests' four classes: pair heartbeats, sent first and dropped once
/// stale; two classes of streams per id; and large frames, a stream each.
pub const LIVENESS: Class = Class(0);
pub const CONSENSUS: Class = Class(1);
pub const REQUESTS: Class = Class(2);
pub const BULK: Class = Class(3);
pub const ALL: [Class; 4] = [LIVENESS, CONSENSUS, REQUESTS, BULK];

/// How long a liveness frame may wait to be sent: long, so no test that
/// expects one to arrive depends on a loaded host's pace.
pub const LIVENESS_AGE: Duration = Duration::from_secs(1);

/// The definitions of [`ALL`], with `max_frame` bounds.
pub fn specs(max_frame: [usize; 4]) -> [ClassSpec; 4] {
    let class = |priority, max_frame, arrivals, streams| ClassSpec {
        priority,
        max_frame,
        arrivals,
        streams,
        max_age: None,
    };
    [
        ClassSpec {
            max_age: Some(LIVENESS_AGE),
            ..class(3, max_frame[0], 1024, Streams::PerId)
        },
        class(2, max_frame[1], 1024, Streams::PerId),
        class(1, max_frame[2], 1024, Streams::PerId),
        class(0, max_frame[3], 16, Streams::PerFrame),
    ]
}

/// The largest frame of each of [`ALL`].
pub const MAX_FRAME: [usize; 4] = [64 << 10, 5 << 20, 1 << 20, (64 << 20) + (64 << 10)];

/// [`ALL`] with the bounds of [`MAX_FRAME`].
pub fn classes() -> Classes {
    with_frames(MAX_FRAME)
}

/// [`ALL`] with the frame bounds `max_frame`.
pub fn with_frames(max_frame: [usize; 4]) -> Classes {
    Classes::new(specs(max_frame)).unwrap()
}

/// The peers' protocol.
pub const ALPN: &[u8] = b"test/1";

/// Node `number`'s secret seed.
pub fn secret(number: u8) -> [u8; 32] {
    [number; 32]
}

/// Node `number`'s key.
pub fn key(number: u8) -> NodeKey {
    public_key(&secret(number))
}

pub fn any_port() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// An address nothing listens on: a port the system gave, let go again.
pub fn vacant_address() -> SocketAddr {
    std::net::UdpSocket::bind(any_port())
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Node `number`'s configuration, on any port.
pub fn config(number: u8) -> Config {
    Config::new(secret(number), ALPN.to_vec(), Some(any_port()))
}

/// A network over QUIC with its driver on a thread of the test's, or on
/// an executor of several threads, which it waits for once dropped: its
/// address is let go, and its peers have heard the close.
pub struct QuicNode {
    quic: Option<Quic>,
    driver: Option<Polled>,
}

enum Polled {
    Thread(std::thread::JoinHandle<()>),
    Task(smol::Task<()>),
}

impl QuicNode {
    pub fn bind(config: Config, inbox: Inbox) -> std::io::Result<Self> {
        let (quic, driver) = Quic::bind(config, inbox)?;
        let thread = std::thread::spawn(move || smol::block_on(driver));
        Ok(Self {
            quic: Some(quic),
            driver: Some(Polled::Thread(thread)),
        })
    }

    /// A node whose driver is a task of [`shared`], polled by whichever of
    /// its threads is free.
    pub fn bind_shared(config: Config, inbox: Inbox) -> std::io::Result<Self> {
        let (quic, driver) = Quic::bind(config, inbox)?;
        Ok(Self {
            quic: Some(quic),
            driver: Some(Polled::Task(shared().spawn(driver))),
        })
    }
}

/// An executor run by four threads, for the whole test binary.
pub fn shared() -> &'static smol::Executor<'static> {
    static SHARED: std::sync::OnceLock<&'static smol::Executor<'static>> =
        std::sync::OnceLock::new();
    SHARED.get_or_init(|| {
        let executor: &'static smol::Executor<'static> = Box::leak(Box::new(smol::Executor::new()));
        for _ in 0..4 {
            std::thread::spawn(move || smol::block_on(executor.run(smol::future::pending::<()>())));
        }
        executor
    })
}

impl std::ops::Deref for QuicNode {
    type Target = Quic;

    fn deref(&self) -> &Quic {
        self.quic.as_ref().expect("a network until dropped")
    }
}

impl Drop for QuicNode {
    fn drop(&mut self) {
        drop(self.quic.take());
        match self.driver.take() {
            Some(Polled::Thread(thread)) => {
                let _ = thread.join();
            }
            Some(Polled::Task(task)) => smol::block_on(task),
            None => {}
        }
    }
}

impl Network for QuicNode {
    fn send(&self, to: NodeKey, class: Class, id: u64, frame: Vec<u8>) -> Result<(), Refused> {
        (**self).send(to, class, id, frame)
    }

    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        (**self).ready(to, class)
    }

    fn lists(&self, peer: &NodeKey) -> bool {
        (**self).lists(peer)
    }

    fn classes(&self) -> Classes {
        (**self).classes()
    }
}

/// A node of `config` with the tests' classes, and arrival queues of its
/// own.
pub fn quic(config: Config) -> std::io::Result<(QuicNode, Arrivals)> {
    quic_of(config, &classes())
}

/// A node of `config` with `classes`, and arrival queues of its own.
pub fn quic_of(config: Config, classes: &Classes) -> std::io::Result<(QuicNode, Arrivals)> {
    let (inbox, arrivals) = vnet::arrivals(classes);
    Ok((QuicNode::bind(config, inbox)?, arrivals))
}

pub fn bind(number: u8) -> (QuicNode, Arrivals) {
    quic(config(number)).unwrap()
}

/// Bind `address` again once the last run has let it go.
pub async fn rebind(number: u8, address: SocketAddr) -> (QuicNode, Arrivals) {
    let started = Instant::now();
    loop {
        match quic(Config::new(secret(number), ALPN.to_vec(), Some(address))) {
            Ok(bound) => return bound,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                // A bound on the wait, not what is tested: a loaded host
                // may take seconds to let the address go.
                assert!(
                    started.elapsed() < Duration::from_secs(30),
                    "{address} stays in use"
                );
                smol::Timer::after(Duration::from_millis(5)).await;
            }
            Err(error) => panic!("{error}"),
        }
    }
}

/// Node `number`, by the key its secret gives, at `address`.
pub fn peer_at(number: u8, address: SocketAddr) -> Peer {
    Peer {
        key: key(number),
        address: Some(address),
    }
}

pub fn peer_of(quic: &Quic) -> Peer {
    Peer {
        key: quic.key(),
        address: Some(quic.local_addr()),
    }
}

/// Nodes 1..=count, each configured with every other.
pub fn cluster(count: u8) -> Vec<(QuicNode, Arrivals)> {
    join(
        (1..=count)
            .map(|number| (config(number), classes()))
            .collect(),
    )
}

/// Nodes `a` and `b`, each configured with the other.
pub fn pair(a: Config, b: Config) -> ((QuicNode, Arrivals), (QuicNode, Arrivals)) {
    pair_of((a, classes()), (b, classes()))
}

/// Nodes `a` and `b`, each of its classes and configured with the other.
pub fn pair_of(
    a: (Config, Classes),
    b: (Config, Classes),
) -> ((QuicNode, Arrivals), (QuicNode, Arrivals)) {
    let mut nodes = join(vec![a, b]);
    let b = nodes.pop().unwrap();
    (nodes.pop().unwrap(), b)
}

/// A node of each configuration and classes, each configured with every
/// other.
fn join(configs: Vec<(Config, Classes)>) -> Vec<(QuicNode, Arrivals)> {
    let nodes: Vec<_> = configs
        .into_iter()
        .map(|(config, classes)| quic_of(config, &classes).unwrap())
        .collect();
    let peers: Vec<Peer> = nodes.iter().map(|(quic, _)| peer_of(quic)).collect();
    for (quic, _) in &nodes {
        quic.set_peers(peers.clone());
    }
    nodes
}

/// Node 1, configured with node 2 at an address nothing listens on yet.
pub fn node_1() -> (QuicNode, Arrivals, SocketAddr) {
    let (a, arrivals) = bind(1);
    let address = vacant_address();
    a.set_peers(vec![peer_at(2, address)]);
    (a, arrivals, address)
}

/// The `percent`th percentile of `sorted`.
pub fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    sorted[(sorted.len() * percent / 100).min(sorted.len() - 1)]
}

pub async fn within<T>(limit: Duration, future: impl Future<Output = T>) -> Option<T> {
    async { Some(future.await) }
        .or(async {
            smol::Timer::after(limit).await;
            None
        })
        .await
}

/// The next frame `queue` takes: within 30 s, a bound on the wait, which a
/// loaded host may stretch, not what a test checks.
pub async fn next(queue: &smol::channel::Receiver<Incoming>) -> Incoming {
    within(Duration::from_secs(30), queue.recv())
        .await
        .expect("a frame within 30 s")
        .unwrap()
}

/// Send, waiting while the queue is full.
pub async fn send(network: &impl Network, to: NodeKey, class: Class, id: u64, frame: Vec<u8>) {
    loop {
        match network.send(to, class, id, frame.clone()) {
            Ok(()) => return,
            Err(Refused::Full) => network.ready(to, class).await,
            Err(refused) => panic!("refused: {refused:?}"),
        }
    }
}

/// Nothing arrives on any class within `limit`.
pub async fn silent(arrivals: &Arrivals, limit: Duration) -> bool {
    let any = async {
        arrivals
            .queue(LIVENESS)
            .recv()
            .or(arrivals.queue(CONSENSUS).recv())
            .or(arrivals.queue(REQUESTS).recv())
            .or(arrivals.queue(BULK).recv())
            .await
    };
    within(limit, any).await.is_none()
}

/// Node `number`'s configuration as a node that takes no connection.
pub fn dialer(number: u8) -> Config {
    Config {
        listen: None,
        ..config(number)
    }
}

/// Node `number`, by the key its secret gives, without an address.
pub fn unaddressed(number: u8) -> Peer {
    Peer {
        key: key(number),
        address: None,
    }
}

/// Dials peers over TCP at the addresses it is told, counting its dials.
#[derive(Default)]
pub struct Tcp {
    addresses: std::sync::Mutex<std::collections::HashMap<NodeKey, SocketAddr>>,
    pub dials: std::sync::atomic::AtomicUsize,
}

impl Tcp {
    /// Dial `key` at `address` from now on.
    pub fn set(&self, key: NodeKey, address: SocketAddr) {
        self.addresses.lock().unwrap().insert(key, address);
    }

    pub fn dials(&self) -> usize {
        self.dials.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Dial for Tcp {
    fn dial(&self, peer: NodeKey, _: Class) -> Dialing {
        self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let address = self.addresses.lock().unwrap().get(&peer).copied();
        Box::pin(async move {
            let address = address.ok_or(std::io::ErrorKind::NotFound)?;
            let stream = smol::net::TcpStream::connect(address).await?;
            Ok(Box::new(stream) as Box<dyn Stream>)
        })
    }
}

/// A node over byte streams on localhost: its driver polled on a thread of
/// the test's, and every TCP connection to `address` handed in.
pub struct DuplexNode {
    pub node: Arc<Duplex>,
    pub address: SocketAddr,
    _accepting: smol::Task<()>,
}

impl DuplexNode {
    pub fn start(config: duplex::Config, inbox: Inbox, peers: Vec<duplex::Peer>) -> Self {
        let (node, driver) = Duplex::new(config, inbox).unwrap();
        node.set_peers(peers);
        std::thread::spawn(move || smol::block_on(driver));
        let node = Arc::new(node);
        let listener = smol::block_on(smol::net::TcpListener::bind(any_port())).unwrap();
        let address = listener.local_addr().unwrap();
        let weak = Arc::downgrade(&node);
        let accepting = smol::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Some(node) = weak.upgrade() else {
                    return;
                };
                node.accept(tcp);
            }
        });
        Self {
            node,
            address,
            _accepting: accepting,
        }
    }
}

impl std::ops::Deref for DuplexNode {
    type Target = Duplex;

    fn deref(&self) -> &Duplex {
        &self.node
    }
}

/// Node `number` over byte streams, with `classes`, listing `peers`, and
/// arrival queues of its own.
pub fn duplex_node(
    number: u8,
    classes: Classes,
    peers: Vec<duplex::Peer>,
    dialer: Option<Arc<Tcp>>,
) -> (DuplexNode, Arrivals) {
    let (inbox, arrivals) = vnet::arrivals(&classes);
    let dialer = dialer.map(|dialer| dialer as Arc<dyn Dial>);
    let config = duplex::Config::new(secret(number), ALPN.to_vec(), dialer);
    (DuplexNode::start(config, inbox, peers), arrivals)
}

/// Node `number` as a peer over byte streams, that this node dials or not.
pub fn streamed(number: u8, dial: bool) -> duplex::Peer {
    duplex::Peer {
        key: key(number),
        dial,
    }
}

/// Send `frame` again every 100 ms until it arrives in `queue`, past any
/// frame of another content: what a stream dropped with a restart loses.
pub async fn resend(
    network: &impl Network,
    to: NodeKey,
    class: Class,
    frame: &[u8],
    queue: &smol::channel::Receiver<Incoming>,
) -> Incoming {
    let arrived = async {
        loop {
            let incoming = queue.recv().await.unwrap();
            if incoming.frame == frame {
                return incoming;
            }
        }
    };
    let sending = async {
        loop {
            let _ = network.send(to, class, 0, frame.to_vec());
            smol::Timer::after(Duration::from_millis(100)).await;
        }
    };
    within(Duration::from_secs(30), arrived.or(sending))
        .await
        .expect("a frame within 30 s")
}
