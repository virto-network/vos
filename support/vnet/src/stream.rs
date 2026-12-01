//! The network over duplex byte streams the caller supplies (a stream
//! through Tor, a TCP connection, a pipe), each authenticated by TLS 1.3
//! bound to node keys as QUIC's connections are; the crate's README
//! states the model and its bounds. Its tasks run where the caller polls
//! its [`Driver`]. What the wire carries:
//!
//! - **A stream per class per peer**, opened by the side that dials it:
//!   after the handshake, the class (a byte), which the accepting side
//!   sends back once it has taken the stream as the peer's; then frames
//!   both ways, each its id (u64, big-endian), its length (u32,
//!   big-endian) and its bytes. A dialing side writes no frame before the
//!   class comes back, so a stream refused takes none of its queue.
//! - **Flow control** is the stream's own: a reader waiting for room in
//!   an arrival queue stops reading, and the stream carries that back to
//!   the sender.
//! - **No server name**: the ALPN names the protocol, as over QUIC.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use futures_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use rustls::pki_types::ServerName;
use smol::future::FutureExt;
use smol::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::executor::{Driver, Spawner, driven};
use crate::tls::{self, Expect, Identity};
use crate::{
    Budgets, Class, Classes, Deliver, Incoming, Network, NodeKey, Outgoing, Refused, Table, short,
    within,
};

/// How long a dial may take, the caller's part included: a stream
/// through Tor to an onion service may take tens of seconds.
const DIAL: Duration = Duration::from_secs(60);
/// How long a stream's handshake may take, its class included, on either
/// side.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Handshakes under way at once on the accepting side: a stream handed in
/// past them is dropped.
const HANDSHAKES: usize = 64;
const MIN_BACKOFF: Duration = Duration::from_millis(50);
/// The longest a dialing side waits before it dials a stream again.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A stream that ends sooner than this after its handshake is backed off
/// from, as a failed dial is: a peer that does not take this node's key
/// learns it only after the handshake, and ends the stream at once.
const SETTLED: Duration = Duration::from_secs(1);
/// The bytes before a frame's: its id and its length.
const HEADER: usize = 12;
/// A frame is read in pieces of at most this many bytes, so a length is
/// not allocated before its bytes arrive.
const PIECE: usize = 64 << 10;

/// A duplex byte stream, ordered and reliable both ways.
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Duplex for T {}

/// A dial's outcome: a byte stream to the peer, or why there is none.
pub type Dialing = Pin<Box<dyn Future<Output = io::Result<Box<dyn Duplex>>> + Send>>;

/// How a node reaches the peers it dials.
pub trait Dial: Send + Sync + 'static {
    /// A byte stream to `peer`, which will carry frames of `class` only,
    /// so a caller may give a class a path of its own (over Tor, a circuit).
    fn dial(&self, peer: NodeKey, class: Class) -> Dialing;
}

/// A peer over byte streams: its key, and which side dials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: NodeKey,
    /// Whether this node dials the peer's streams. Otherwise the peer dials
    /// them, and this node's caller hands them in ([`Stream::accept`]).
    pub dial: bool,
}

/// A node's network over byte streams.
pub struct Config {
    /// The node's secret seed: its key.
    pub secret: [u8; 32],
    /// The ALPN protocol name, 1 to 255 bytes: a stream that names another
    /// is closed.
    pub alpn: Vec<u8>,
    pub classes: Classes,
    pub peers: Vec<Peer>,
    /// What dials the peers this node dials. Without one, a link to such a
    /// peer is down for good.
    pub dialer: Option<Arc<dyn Dial>>,
}

impl Config {
    pub fn new(
        secret: [u8; 32],
        alpn: Vec<u8>,
        classes: Classes,
        dialer: Option<Arc<dyn Dial>>,
    ) -> Self {
        Self {
            secret,
            alpn,
            classes,
            peers: Vec::new(),
            dialer,
        }
    }
}

/// The network over byte streams. Dropping it ends its [`Driver`], and
/// with it every stream.
pub struct Stream {
    inner: Arc<Inner>,
    /// Dropped with the network: it ends the driver.
    _stop: smol::channel::Sender<()>,
}

struct Inner {
    identity: Identity,
    acceptor: TlsAcceptor,
    dialer: Option<Arc<dyn Dial>>,
    carrying: Carrying,
    links: Mutex<HashMap<NodeKey, Link>>,
    /// The handshakes under way on the accepting side.
    places: Arc<smol::lock::Semaphore>,
    spawner: Spawner,
}

impl Stream {
    /// A network of `config`'s peers, delivering what they send to
    /// `deliver`, arrival queues made for `config.classes`
    /// ([`arrivals`](crate::arrivals)). It dials and reads only while the
    /// caller polls the [`Driver`], on any executor or thread.
    pub fn new(config: Config, deliver: Deliver) -> io::Result<(Self, Driver)> {
        let refuse = |what: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, what.to_owned()));
        if config.alpn.is_empty() || config.alpn.len() > 255 {
            return refuse("an ALPN name of 1 to 255 bytes");
        }
        if *deliver.classes() != config.classes {
            return refuse("arrival queues of another table of classes");
        }
        let identity = Identity::new(&config.secret);
        let table = Table::default();
        let listed = Arc::clone(&table);
        let configured: Expect =
            Arc::new(move |key| listed.read().expect("the peer table").contains(key));
        let acceptor = TlsAcceptor::from(Arc::new(identity.server(configured, &config.alpn)));
        let (spawner, stop, driver) = driven();
        let inner = Arc::new(Inner {
            identity,
            acceptor,
            dialer: config.dialer,
            carrying: Carrying {
                classes: config.classes,
                deliver,
                table,
                alpn: config.alpn.into(),
            },
            links: Mutex::new(HashMap::new()),
            places: Arc::new(smol::lock::Semaphore::new(HANDSHAKES)),
            spawner,
        });
        inner.set_peers(config.peers);
        Ok((Self { inner, _stop: stop }, driver))
    }

    /// This node's public key.
    pub fn key(&self) -> NodeKey {
        self.inner.identity.key
    }

    /// Replace the peer table: a peer gone loses its streams, both ways.
    /// Frames it sent that are already in the arrival queues stay there.
    /// Of peers listed twice under one key, the last counts; this node's
    /// own key is left out.
    pub fn set_peers(&self, peers: Vec<Peer>) {
        self.inner.set_peers(peers);
    }

    /// A byte stream a peer dialed, which this node's caller took: once its
    /// handshake shows a configured peer that dials this node, it is that
    /// peer's stream of the class it names, in place of the one before.
    /// One handed in while the handshakes under way are at their bound is
    /// dropped.
    pub fn accept(&self, stream: impl Duplex) {
        let Some(place) = self.inner.places.try_acquire_arc() else {
            tracing::debug!("a stream handed in past the handshakes under way");
            return;
        };
        let inner = Arc::downgrade(&self.inner);
        let acceptor = self.inner.acceptor.clone();
        let carrying = self.inner.carrying.clone();
        let stream: Box<dyn Duplex> = Box::new(stream);
        let accepted = async move {
            let handshake = carrying.accepted(&acceptor, stream);
            let accepted = within(HANDSHAKE, handshake).await.flatten();
            drop(place);
            if let (Some((tls, key, class)), Some(inner)) = (accepted, Weak::upgrade(&inner)) {
                inner.carry(key, class, tls);
            }
        };
        if let Some(task) = self.inner.spawner.spawn(accepted) {
            task.detach();
        }
    }
}

impl Inner {
    fn set_peers(&self, peers: Vec<Peer>) {
        let own = self.identity.key;
        let peers: HashMap<NodeKey, Peer> = peers
            .into_iter()
            .filter(|peer| peer.key != own)
            .map(|peer| (peer.key, peer))
            .collect();
        let mut links = self.links.lock().expect("the links");
        *self.carrying.table.write().expect("the peer table") = peers.keys().copied().collect();
        let mut kept = HashMap::new();
        for (key, peer) in peers {
            let link = match links.remove(&key) {
                Some(link) if link.peer == peer => link,
                _ => Link::spawn(self, peer),
            };
            kept.insert(key, link);
        }
        // Dropping a link stops its tasks, which drop its streams.
        *links = kept;
    }

    /// Carry `tls`, a stream `key` dialed for `class`, in place of the one
    /// before, if `key` is a configured peer that dials this node.
    fn carry(&self, key: NodeKey, class: Class, tls: TlsStream<Box<dyn Duplex>>) {
        let mut links = self.links.lock().expect("the links");
        let Some(link) = links.get_mut(&key).filter(|link| !link.peer.dial) else {
            tracing::warn!(
                from = short(&key),
                "a stream from a peer this node dials, or does not list"
            );
            return;
        };
        let queue = link.queues[usize::from(class)].clone();
        let carrying = self.carrying.clone();
        let carried = async move {
            // Taken: the class goes back, and the dialing side may write.
            let mut tls = tls;
            let taken = async {
                tls.write_all(&[class.0]).await?;
                tls.flush().await
            };
            if taken.await.is_ok() {
                carrying.carry(tls, key, class, &queue).await;
            }
        };
        // The task before is dropped, and its stream with it.
        link.tasks[usize::from(class)] = self.spawner.spawn(carried);
    }
}

/// The sending side to one peer: a queue per class, and the tasks that
/// carry its streams.
struct Link {
    peer: Peer,
    frames: Box<[smol::channel::Sender<Outgoing>]>,
    /// For a peer that dials this node: each class's queue, for the stream
    /// it dials next.
    queues: Box<[smol::channel::Receiver<Outgoing>]>,
    /// The bytes its queued frames hold, per class.
    queued: Arc<Budgets>,
    /// Per class: the task that dials its stream, or the one that carries
    /// the stream the peer dialed last.
    tasks: Box<[Option<smol::Task<()>>]>,
}

impl Link {
    fn spawn(inner: &Inner, peer: Peer) -> Self {
        let classes = &inner.carrying.classes;
        let (frames, queues): (Vec<_>, Vec<_>) =
            classes.iter().map(|_| smol::channel::unbounded()).unzip();
        let mut tasks: Box<[_]> = classes.iter().map(|_| None).collect();
        let queues = match (peer.dial, &inner.dialer) {
            (false, _) => queues.into(),
            (true, Some(dialer)) => {
                let mut client = inner.identity.client(&inner.carrying.alpn, peer.key);
                client.enable_sni = false;
                let connector = TlsConnector::from(Arc::new(client));
                for ((class, _), queue) in classes.iter().zip(queues) {
                    let outbound = Outbound {
                        carrying: inner.carrying.clone(),
                        dialer: Arc::clone(dialer),
                        connector: connector.clone(),
                        key: peer.key,
                        class,
                    };
                    tasks[usize::from(class)] = inner.spawner.spawn(outbound.run(queue));
                }
                Box::default()
            }
            // No dialer: its queues are dropped, so they take nothing.
            (true, None) => Box::default(),
        };
        Self {
            peer,
            frames: frames.into(),
            queues,
            queued: Budgets::with(
                classes
                    .iter()
                    .map(|(class, _)| classes.queue(class))
                    .collect(),
            ),
            tasks,
        }
    }
}

/// What every stream's task shares.
#[derive(Clone)]
struct Carrying {
    classes: Classes,
    deliver: Deliver,
    table: Table,
    alpn: Arc<[u8]>,
}

impl Carrying {
    /// The peer's key and class of a stream it dialed, once its handshake
    /// is done.
    async fn accepted(
        &self,
        acceptor: &TlsAcceptor,
        stream: Box<dyn Duplex>,
    ) -> Option<(TlsStream<Box<dyn Duplex>>, NodeKey, Class)> {
        let mut tls = match acceptor.accept(stream).await {
            Ok(tls) => tls,
            Err(error) => {
                tracing::debug!(%error, "a stream's handshake failed");
                return None;
            }
        };
        let (_, connection) = tls.get_ref();
        if connection.alpn_protocol() != Some(&self.alpn[..]) {
            return None;
        }
        let key = tls::peer_key(connection.peer_certificates()?)?;
        let mut class = [0u8];
        tls.read_exact(&mut class).await.ok()?;
        let class = Class(class[0]);
        self.classes.get(class)?;
        Some((tls.into(), key, class))
    }

    /// Read and write `tls`, `key`'s stream of `class`, until it ends
    /// either way.
    async fn carry(
        &self,
        tls: TlsStream<Box<dyn Duplex>>,
        key: NodeKey,
        class: Class,
        queue: &smol::channel::Receiver<Outgoing>,
    ) {
        let max_age = self.classes.get(class).and_then(|spec| spec.max_age);
        let (reader, writer) = smol::io::split(tls);
        self.read(reader, key, class)
            .or(write(writer, queue, max_age))
            .await;
    }

    /// Deliver the frames `key` sends on its stream of `class`, until the
    /// stream ends or breaks the protocol.
    async fn read(&self, mut reader: impl AsyncRead + Unpin, key: NodeKey, class: Class) {
        let limit = self.classes.max_frame(class);
        loop {
            let mut header = [0u8; HEADER];
            if reader.read_exact(&mut header).await.is_err() {
                return;
            }
            let (id, length) = header.split_at(8);
            let id = u64::from_be_bytes(id.try_into().expect("eight bytes"));
            let length = u32::from_be_bytes(length.try_into().expect("four bytes")) as usize;
            if length > limit {
                tracing::warn!(
                    from = short(&key),
                    ?class,
                    length,
                    "a frame over its class's bound"
                );
                return;
            }
            let mut frame = Vec::new();
            while frame.len() < length {
                let start = frame.len();
                // Doubling, up to the length, and never past it.
                frame.reserve_exact(start.max(PIECE).min(length - start));
                frame.resize(start + (length - start).min(PIECE), 0);
                if reader.read_exact(&mut frame[start..]).await.is_err() {
                    return;
                }
            }
            if !self.table.read().expect("the peer table").contains(&key) {
                return;
            }
            if !self
                .deliver
                .deliver(class, Incoming::new(key, id, frame))
                .await
            {
                return;
            }
        }
    }
}

/// Write the frames queued for one stream until it fails or the queue
/// closes. A frame of a class with an age, taken once it has waited
/// longer, is dropped.
async fn write(
    mut writer: impl AsyncWrite + Unpin,
    queue: &smol::channel::Receiver<Outgoing>,
    max_age: Option<Duration>,
) {
    while let Ok(frame) = queue.recv().await {
        if max_age.is_some_and(|age| frame.queued.elapsed() > age) {
            continue;
        }
        let length = u32::try_from(frame.frame.len()).expect("a frame within its class's bound");
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(&frame.stream.to_be_bytes());
        header[8..].copy_from_slice(&length.to_be_bytes());
        let written = async {
            if frame.frame.len() <= PIECE {
                // One record for a small frame and its header.
                writer
                    .write_all(&[&header[..], &frame.frame].concat())
                    .await?;
            } else {
                writer.write_all(&header).await?;
                writer.write_all(&frame.frame).await?;
            }
            if queue.is_empty() {
                writer.flush().await?;
            }
            Ok::<_, io::Error>(())
        };
        if written.await.is_err() {
            return;
        }
    }
}

/// A peer's stream of one class, dialed by this node.
struct Outbound {
    carrying: Carrying,
    dialer: Arc<dyn Dial>,
    connector: TlsConnector,
    key: NodeKey,
    class: Class,
}

impl Outbound {
    /// Dial the stream, carry it until it ends, and dial it again: at once
    /// after a stream that lasted, after a backoff otherwise.
    async fn run(self, queue: smol::channel::Receiver<Outgoing>) {
        let mut backoff = MIN_BACKOFF;
        loop {
            if let Some(tls) = self.dialed().await {
                let carried = Instant::now();
                self.carrying.carry(tls, self.key, self.class, &queue).await;
                if carried.elapsed() >= SETTLED {
                    backoff = MIN_BACKOFF;
                    continue;
                }
            }
            smol::Timer::after(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    /// A new stream, its handshake done, its class sent and sent back.
    async fn dialed(&self) -> Option<TlsStream<Box<dyn Duplex>>> {
        let stream = match within(DIAL, self.dialer.dial(self.key, self.class)).await? {
            Ok(stream) => stream,
            Err(error) => {
                tracing::debug!(to = short(&self.key), %error, "dial failed");
                return None;
            }
        };
        let handshake = async {
            // Not sent: the name is only what the TLS library asks for.
            let name = ServerName::try_from("vnet").expect("a DNS name");
            let mut tls = self.connector.connect(name, stream).await.ok()?;
            if tls.get_ref().1.alpn_protocol() != Some(&self.carrying.alpn[..]) {
                return None;
            }
            tls.write_all(&[self.class.0]).await.ok()?;
            tls.flush().await.ok()?;
            let mut taken = [0u8];
            tls.read_exact(&mut taken).await.ok()?;
            (taken[0] == self.class.0).then(|| TlsStream::from(tls))
        };
        within(HANDSHAKE, handshake).await.flatten()
    }
}

impl Network for Stream {
    fn send(&self, to: NodeKey, class: Class, stream: u64, frame: Vec<u8>) -> Result<(), Refused> {
        let classes = &self.inner.carrying.classes;
        if classes.get(class).is_none() {
            return Err(Refused::UnknownClass);
        }
        if frame.len() > classes.max_frame(class) {
            return Err(Refused::TooLarge);
        }
        let links = self.inner.links.lock().expect("the links");
        let link = links.get(&to).ok_or(Refused::UnknownPeer)?;
        let held = link
            .queued
            .try_hold(class, frame.len())
            .ok_or(Refused::Full)?;
        let outgoing = Outgoing {
            class,
            stream,
            frame,
            _held: held,
            queued: Instant::now(),
        };
        link.frames[usize::from(class)]
            .try_send(outgoing)
            .map_err(|_| Refused::Closed)
    }

    fn classes(&self) -> Classes {
        self.inner.carrying.classes.clone()
    }

    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let queued = self
            .inner
            .links
            .lock()
            .expect("the links")
            .get(&to)
            .filter(|_| self.inner.carrying.classes.get(class).is_some())
            .map(|link| Arc::clone(&link.queued));
        Box::pin(async move {
            if let Some(queued) = queued {
                queued.room(class).await;
            }
        })
    }
}
