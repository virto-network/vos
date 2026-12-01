//! The network over QUIC (quinn on smol), with TLS 1.3 bound to node
//! keys both ways; the crate's README states the model and its bounds.
//! What the wire carries:
//!
//! - **Restarts.** The name a node dials a peer with (the TLS server
//!   name, in the clear) is derived from its run's incarnation and the
//!   peer's key: a peer dialing in with a name other than its last also
//!   closes this node's connection to its old run, which redials. The
//!   name is the same for every dial of one run to one peer, and no two
//!   peers are given the same.
//! - **Streams** are unidirectional, sent by class priority. One opens
//!   with its class and id (a byte, then a u64, big-endian), then carries
//!   frames, each a length (u32, big-endian) and its bytes.
//! - **Flow control.** The connection's receive window is unlimited and a
//!   stream's is `STREAM_WINDOW`; a frame takes its bytes from its peer's
//!   budget for its class before it is read, so past it a stream waits
//!   unread and flow control pushes back to the sender.
//! - **Keepalives** only from a node that takes no connection, at a third
//!   of its idle time: its connections are how its peers reach it.
//!   Otherwise a connection is kept up by what is sent on it; an idle one
//!   closes after [`IDLE`], and the next send redials.
//! - **A node that takes no connection** grants its peers streams on the
//!   connections it dials, and sends no server name.

use std::collections::{HashMap, HashSet};
use std::future::{Future, IntoFuture};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use event_listener::Event;
use quinn::VarInt;
use ring::rand::SecureRandom;
use smol::future::FutureExt;

use crate::tls::{self, Expect, Identity};
use crate::{Class, Classes, Deliver, Network, NodeKey, Peer, Refused};

mod admit;
mod ids;
mod receive;
mod send;

use crate::executor::{Runner, Spawner};
pub use admit::{Admission, Handshakes, Place};
use receive::{Receiving, accept};
use send::{Link, Outgoing};

/// An idle connection closes after this long.
pub const IDLE: Duration = Duration::from_secs(30);
/// What one stream may have in flight unread.
const STREAM_WINDOW: u32 = 1 << 20;
/// What a connection may have in flight unacknowledged, for every stream:
/// well above the share of the streams of single frames, so they never
/// fill it.
const SEND_WINDOW: u64 = 16 << 20;
/// Frames of one class of streams per frame in flight at once on one
/// connection.
const FRAME_STREAMS: usize = 4;
/// The round trip assumed before one is measured: a cluster's, not the
/// internet's, so a lost first packet is sent again soon.
const INITIAL_RTT: Duration = Duration::from_millis(100);
/// A dial gives up after this long and is tried again, so a peer that
/// comes back is reached soon, not at the end of a long retransmission
/// backoff.
const DIAL: Duration = Duration::from_secs(2);
const MIN_BACKOFF: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(1);
/// A connection that closes sooner than this after it was made is backed
/// off from, as a refused one is.
const SETTLED: Duration = Duration::from_secs(1);
/// The bytes before a stream's frames: its class and id.
const HEADER: usize = 9;
/// Streams a peer may hold open at once, unless configured otherwise.
const STREAMS: u32 = 1 << 13;
/// How long a long-lived stream stays quiet before it is finished, unless
/// configured otherwise.
const QUIET: Duration = Duration::from_secs(10);
/// How long a network dropped waits for its peers to hear the close.
const CLOSING: Duration = Duration::from_millis(100);
/// QUIC's CRYPTO_ERROR codes: 0x100 plus a TLS alert's code.
const CRYPTO_ERRORS: std::ops::Range<u64> = 0x100..0x200;

/// Codes a connection or stream is closed with.
mod code {
    use quinn::VarInt;

    pub const CLOSED: VarInt = VarInt::from_u32(0);
    /// The peer dialed in as a new incarnation.
    pub const RESTARTED: VarInt = VarInt::from_u32(1);
    /// The peer is no longer configured.
    pub const UNCONFIGURED: VarInt = VarInt::from_u32(2);
    /// A frame over its class's bound.
    pub const TOO_LARGE: VarInt = VarInt::from_u32(3);
    /// A stream with no class; or, closing a connection, too many streams
    /// that broke the protocol.
    pub const MALFORMED: VarInt = VarInt::from_u32(4);
    /// A newer connection from the same key took this one's place.
    pub const REPLACED: VarInt = VarInt::from_u32(5);
}

/// A node's endpoint.
pub struct Config {
    /// The node's secret seed: its key, and what its stateless-reset and
    /// connection-id keys are derived from.
    pub secret: [u8; 32],
    /// Where the node takes its peers' connections. A node without one
    /// takes none: it dials each peer that has an address as soon as the
    /// peer is listed, keeps the connection up, and reads what the peer
    /// sends on it; a peer without an address it cannot reach.
    pub listen: Option<SocketAddr>,
    /// The ALPN protocol name, 1 to 255 bytes: the endpoint takes only a
    /// connection that names it, and its stateless-reset and connection-id
    /// keys are derived under it, so one secret's endpoints of different
    /// protocols have different keys.
    pub alpn: Vec<u8>,
    pub classes: Classes,
    pub peers: Vec<Peer>,
    /// Streams a peer may hold open at once on the connection it writes on
    /// to this node (its own dial, or on a node without `listen` this
    /// node's): a long-lived stream per busy id and class, and the streams
    /// of single frames. More wait for one to finish. Times a stream's
    /// window, it bounds what a peer's streams not being read hold.
    pub streams: u32,
    /// A long-lived stream quiet for this long is finished, so streams
    /// held open are those of ids busy lately.
    pub quiet: Duration,
    /// A connection quiet for this long closes: [`IDLE`] by default. A
    /// node without `listen` keeps its connections up with keepalives at
    /// a third of it; QUIC closes a connection at the shorter of both
    /// sides' idle times, so its peers set theirs no shorter.
    pub idle: Duration,
    /// Whether a peer's connection into this node follows the peer to a
    /// new address (a NAT's new mapping), once QUIC has validated the new
    /// path. Off by default: such a connection then ends, by idling out.
    /// A node without `listen` takes no connection, so it has none to move.
    pub migration: bool,
}

impl Config {
    pub fn new(
        secret: [u8; 32],
        listen: Option<SocketAddr>,
        alpn: Vec<u8>,
        classes: Classes,
    ) -> Self {
        Self {
            secret,
            listen,
            alpn,
            classes,
            peers: Vec::new(),
            streams: STREAMS,
            quiet: QUIET,
            idle: IDLE,
            migration: false,
        }
    }

    /// Refuse what would panic, stall or never take a frame.
    fn check(&self, deliver: &Deliver) -> io::Result<()> {
        let refuse = |what: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, what.to_owned()));
        if self.alpn.is_empty() || self.alpn.len() > 255 {
            return refuse("an ALPN name of 1 to 255 bytes");
        }
        if self.streams == 0 {
            return refuse("no stream a peer may send on");
        }
        if quinn::IdleTimeout::try_from(self.idle).is_err() {
            return refuse("an idle timeout QUIC cannot carry");
        }
        if *deliver.classes() != self.classes {
            return refuse("arrival queues of another table of classes");
        }
        Ok(())
    }
}

/// The network over QUIC. Dropping it closes every connection, waits up
/// to `CLOSING` for the peers to hear it (blocking the thread that drops
/// it), and stops every task.
pub struct Quic {
    inner: Arc<Inner>,
    /// Peers' connections accepted, on a node that listens.
    _accept: Option<smol::Task<()>>,
    /// Dropped last: it stops the network's thread.
    _runner: Runner,
}

struct Inner {
    identity: Identity,
    /// This run's incarnation: a random key, which the name it dials each
    /// peer with is derived from.
    incarnation: ring::hmac::Key,
    endpoint: quinn::Endpoint,
    /// What this node dials with: on a node that listens, the dialed side
    /// may open no stream.
    dialing: Arc<quinn::TransportConfig>,
    /// Whether the node takes connections.
    listens: bool,
    table: Table,
    links: Mutex<HashMap<NodeKey, Link>>,
    inbound: Arc<Mutex<Inbound>>,
    admission: Arc<Admission>,
    receiving: Receiving,
    classes: Classes,
    alpn: Vec<u8>,
    quiet: Duration,
    spawner: Spawner,
}

impl Quic {
    /// Bind `config.listen` and start accepting the configured peers; or,
    /// without it, bind any port and dial them. What they send goes to
    /// `deliver`, arrival queues made for `config.classes` ([`arrivals`](crate::arrivals)).
    pub fn bind(config: Config, deliver: Deliver) -> io::Result<Self> {
        config.check(&deliver)?;
        let identity = Identity::new(&config.secret);
        let listens = config.listen.is_some();
        let dialing = if listens {
            transport(0, config.idle)
        } else {
            let mut dialing = transport(config.streams, config.idle);
            dialing.keep_alive_interval(Some(config.idle / 3));
            dialing
        };
        let table = Table::default();
        let listed = Arc::clone(&table);
        let configured: Expect =
            Arc::new(move |key| listed.read().expect("the peer table").contains(key));
        let accepting = Arc::new(transport(config.streams, config.idle));
        let server = config.listen.map(|_| {
            let mut server = server(&identity, configured, &config.alpn, accepting);
            server.migration(config.migration);
            server
        });
        let socket = match config.listen {
            Some(address) => UdpSocket::bind(address)?,
            None => any_port()?,
        };
        let runner = Runner::start()?;
        let endpoint = quinn::Endpoint::new(
            ids::endpoint(&config.secret, &config.alpn),
            server,
            socket,
            Arc::new(Runtime(runner.spawner())),
        )?;
        let mut incarnation = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut incarnation)
            .map_err(|_| io::Error::other("no randomness"))?;
        let inner = Arc::new(Inner {
            identity,
            incarnation: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &incarnation),
            endpoint,
            dialing: Arc::new(dialing),
            listens,
            receiving: Receiving {
                classes: config.classes.clone(),
                deliver,
                table: Arc::clone(&table),
                spawner: runner.spawner(),
            },
            table,
            links: Mutex::new(HashMap::new()),
            inbound: Arc::default(),
            admission: Arc::new(Admission::new(Handshakes::default())),
            classes: config.classes,
            alpn: config.alpn,
            quiet: config.quiet,
            spawner: runner.spawner(),
        });
        inner.set_peers(config.peers);
        let accept = listens.then(|| {
            runner
                .spawner()
                .spawn(accept(Arc::clone(&inner)))
                .expect("the network's executor runs while it is open")
        });
        Ok(Self {
            inner,
            _accept: accept,
            _runner: runner,
        })
    }

    /// The address this node's endpoint is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner
            .endpoint
            .local_addr()
            .expect("a bound endpoint's address")
    }

    /// This node's public key.
    pub fn key(&self) -> NodeKey {
        self.inner.identity.key
    }

    /// Replace the peer table, without a restart: a peer gone loses its
    /// connections, both ways, and one at a new address the connection
    /// this node dialed. A peer without an address is written to on the
    /// connection it makes to this node, if this node listens; to a node
    /// without `listen`, it is closed. Frames it sent that are already
    /// in the arrival queues stay there. Of peers listed twice under one
    /// key, the last counts; this node's own key is left out.
    pub fn set_peers(&self, peers: Vec<Peer>) {
        self.inner.set_peers(peers);
    }
}

impl Drop for Quic {
    fn drop(&mut self) {
        self.inner.close();
        // Let the peers hear the close, briefly, before the thread stops.
        smol::block_on(within(CLOSING, self.inner.endpoint.wait_idle()));
    }
}

impl Inner {
    /// The name this run dials `peer` with: `vnet-` and, in hex, the first
    /// 8 bytes of an HMAC-SHA256 of the peer's key under the run's
    /// incarnation. It is the same for every dial of one run, so a new one
    /// tells the peer of a restart, and differs from peer to peer, so no
    /// value in the clear is common to two peers' paths.
    fn name(&self, peer: &NodeKey) -> String {
        let tag = ring::hmac::sign(&self.incarnation, peer);
        let name: String = tag.as_ref()[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("vnet-{name}")
    }

    /// Close every connection.
    fn close(&self) {
        let links = std::mem::take(&mut *self.links.lock().expect("the links"));
        self.endpoint.close(code::CLOSED, b"");
        // Dropping a link stops its task.
        drop(links);
    }

    fn set_peers(&self, peers: Vec<Peer>) {
        let own = self.identity.key;
        let peers: HashMap<NodeKey, Peer> = peers
            .into_iter()
            .filter(|peer| peer.key != own)
            .map(|peer| (peer.key, peer))
            .collect();
        let mut links = self.links.lock().expect("the links");
        let table: HashSet<NodeKey> = peers.keys().copied().collect();
        let listed: Vec<Peer> = peers.values().cloned().collect();
        self.admission.set_peers(&listed);
        *self.table.write().expect("the peer table") = table.clone();
        let mut inbound = self.inbound.lock().expect("the inbound connections");
        // A key gone loses its connection into this node, and what its
        // readers hold.
        inbound.connections.retain(|key, connection| {
            let kept = table.contains(key);
            if !kept {
                connection.close(code::UNCONFIGURED, b"");
            }
            kept
        });
        let mut kept = HashMap::new();
        for (key, peer) in peers {
            let link = match links.remove(&key) {
                Some(link) if link.peer == peer && link.running() => link,
                _ => Link::spawn(self, peer),
            };
            kept.insert(key, link);
        }
        // Under the lock `dialed` takes, before a new link first looks for
        // its peer's connection, so one that arrives after the look wakes
        // it.
        inbound.answering = kept
            .iter()
            .filter_map(|(key, link)| Some((*key, Arc::clone(link.arrived.as_ref()?))))
            .collect();
        drop(inbound);
        // Dropping a link stops its task, which closes its connection.
        *links = kept;
    }

    /// Peer `from` dialed in with `name`: if that is a new incarnation,
    /// this node's connection to it reached the old one. A peer without an
    /// address has no such connection: it is written to on the one it
    /// dialed in on.
    fn dialed_in(&self, from: &NodeKey, name: Option<String>) {
        let mut links = self.links.lock().expect("the links");
        let Some(link) = links
            .get_mut(from)
            .filter(|link| link.peer.address.is_some())
        else {
            return;
        };
        if link.incarnation.is_some()
            && link.incarnation != name
            && let Some(connection) = link.connection.lock().expect("the connection").as_ref()
        {
            connection.close(code::RESTARTED, b"");
        }
        link.incarnation = name;
    }

    /// `connection`, just authenticated as `key`'s: whether the key is
    /// configured, and then the connection takes the place of the key's
    /// earlier one into this node, which closes, and the address it came
    /// from has the key's handshake places. The table is read under the
    /// inbound connections' lock, so a removal that comes meanwhile finds
    /// the connection and closes it.
    fn dialed(&self, key: NodeKey, connection: &quinn::Connection) -> bool {
        let mut inbound = self.inbound.lock().expect("the inbound connections");
        if !self.configured(&key) {
            return false;
        }
        self.admission.seen(&key, connection.remote_address().ip());
        if let Some(earlier) = inbound.connections.insert(key, connection.clone()) {
            earlier.close(code::REPLACED, b"");
        }
        if let Some(arrived) = inbound.answering.get(&key) {
            arrived.notify(usize::MAX);
        }
        true
    }

    /// `connection`, `key`'s, ended: forget it, unless a newer one took
    /// its place.
    fn hung_up(&self, key: &NodeKey, connection: &quinn::Connection) {
        let mut inbound = self.inbound.lock().expect("the inbound connections");
        if inbound
            .connections
            .get(key)
            .is_some_and(|held| held.stable_id() == connection.stable_id())
        {
            inbound.connections.remove(key);
        }
    }

    /// Whether a configured peer has `key`.
    fn configured(&self, key: &NodeKey) -> bool {
        self.table.read().expect("the peer table").contains(key)
    }
}

/// The connections peers made into this node.
#[derive(Default)]
pub(super) struct Inbound {
    /// Each configured key's connection.
    connections: HashMap<NodeKey, quinn::Connection>,
    /// What wakes the link to a peer without an address once the peer's
    /// connection arrives.
    answering: HashMap<NodeKey, Arc<Event>>,
}

impl Inbound {
    /// `key`'s connection, while it is open.
    pub(super) fn open(&self, key: &NodeKey) -> Option<quinn::Connection> {
        self.connections
            .get(key)
            .filter(|connection| connection.close_reason().is_none())
            .cloned()
    }
}

/// A socket on any port of every address, for a node that only dials:
/// IPv6 and IPv4 alike where the system has both.
fn any_port() -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let both = || -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(false)?;
        socket.bind(&SockAddr::from(SocketAddr::from((
            Ipv6Addr::UNSPECIFIED,
            0,
        ))))?;
        Ok(socket.into())
    };
    both().or_else(|_| UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)))
}

/// `future`'s output, unless `limit` passes first.
async fn within<T>(limit: Duration, future: impl IntoFuture<Output = T>) -> Option<T> {
    async { Some(future.await) }
        .or(async {
            smol::Timer::after(limit).await;
            None
        })
        .await
}

fn transport(streams: u32, idle: Duration) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_uni_streams(VarInt::from_u32(streams))
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .send_window(SEND_WINDOW)
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(idle).expect("an idle timeout checked at bind"),
        ))
        .initial_rtt(INITIAL_RTT)
        .keep_alive_interval(None)
        .datagram_receive_buffer_size(None);
    transport
}

impl Network for Quic {
    fn send(&self, to: NodeKey, class: Class, stream: u64, frame: Vec<u8>) -> Result<(), Refused> {
        if self.inner.classes.get(class).is_none() {
            return Err(Refused::UnknownClass);
        }
        if frame.len() > self.inner.classes.max_frame(class) {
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
        link.frames.try_send(outgoing).map_err(|_| Refused::Closed)
    }

    fn classes(&self) -> Classes {
        self.inner.classes.clone()
    }

    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let queued = self
            .inner
            .links
            .lock()
            .expect("the links")
            .get(&to)
            .filter(|_| self.inner.classes.get(class).is_some())
            .map(|link| Arc::clone(&link.queued));
        Box::pin(async move {
            if let Some(queued) = queued {
                queued.room(class).await;
            }
        })
    }
}

/// The accepting side of protocol `alpn` for the node whose secret seed
/// is `secret`, taking a dialing side whose key `allowed` takes, with TLS
/// 1.3 bound to node keys as between peers. No session resumes: every
/// handshake checks the key. `alpn` is 1 to 255 bytes, which TLS carries.
/// Address validation, migration and bounds on connections are the
/// caller's; [`Admission`] bounds its handshakes as a [`Quic`] endpoint's
/// are.
pub fn server_config(
    secret: &[u8; 32],
    alpn: &[u8],
    allowed: impl Fn(&NodeKey) -> bool + Send + Sync + 'static,
    transport: Arc<quinn::TransportConfig>,
) -> quinn::ServerConfig {
    server(&Identity::new(secret), Arc::new(allowed), alpn, transport)
}

/// The dialing side of protocol `alpn` for the node whose secret seed is
/// `secret`, pinned to the accepting side whose key is `server`. `alpn` is
/// 1 to 255 bytes, which TLS carries.
pub fn client_config(
    secret: &[u8; 32],
    alpn: &[u8],
    server: NodeKey,
    transport: Arc<quinn::TransportConfig>,
) -> quinn::ClientConfig {
    client(&Identity::new(secret), alpn, server, transport, true)
}

/// The endpoint's configuration of protocol `alpn` for the node whose
/// secret seed is `secret`, as a [`Quic`] endpoint's: QUIC version 1, its
/// stateless resets and connection ids keyed by the secret and the ALPN
/// name, apart from the secret's endpoints of other protocols.
pub fn endpoint_config(secret: &[u8; 32], alpn: &[u8]) -> quinn::EndpointConfig {
    ids::endpoint(secret, alpn)
}

/// quinn's smol runtime, spawning on a network's executor.
#[derive(Debug)]
pub struct Runtime(pub Spawner);

impl quinn::Runtime for Runtime {
    fn new_timer(&self, at: Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::Runtime::new_timer(&quinn::SmolRuntime, at)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        if let Some(task) = self.0.spawn(future) {
            task.detach();
        }
    }

    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        quinn::Runtime::wrap_udp_socket(&quinn::SmolRuntime, socket)
    }
}

/// The configured peers' keys: what the accepting side takes.
type Table = Arc<RwLock<HashSet<NodeKey>>>;

/// The accepting side of protocol `alpn` over `identity`, taking the keys
/// `expect` takes.
fn server(
    identity: &Identity,
    expect: Expect,
    alpn: &[u8],
    transport: Arc<quinn::TransportConfig>,
) -> quinn::ServerConfig {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(identity.server(expect, alpn))
        .expect("a TLS 1.3 configuration for QUIC");
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport);
    config
}

/// The dialing side of protocol `alpn` over `identity`, pinned to `peer`,
/// sending the name it dials with if `named`.
fn client(
    identity: &Identity,
    alpn: &[u8],
    peer: NodeKey,
    transport: Arc<quinn::TransportConfig>,
    named: bool,
) -> quinn::ClientConfig {
    let mut tls = identity.client(alpn, peer);
    tls.enable_sni = named;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .expect("a TLS 1.3 configuration for QUIC");
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport);
    config
}

/// The peer key a connection was authenticated with.
fn peer_key(connection: &quinn::Connection) -> Option<NodeKey> {
    let identity = connection.peer_identity()?;
    let keys = identity
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .ok()?;
    tls::peer_key(&keys)
}

/// The name a dialing side gave, which carries its incarnation.
fn server_name(connection: &quinn::Connection) -> Option<String> {
    connection
        .handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .server_name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arrivals, ClassSpec, Streams};

    fn bound(config: Config) -> io::Result<(Quic, Arrivals)> {
        let (deliver, arrivals) = crate::arrivals(&config.classes);
        Ok((Quic::bind(config, deliver)?, arrivals))
    }

    #[test]
    fn configuration_that_takes_no_frame_is_refused() {
        let classes = Classes::new([ClassSpec {
            priority: 0,
            max_frame: 1,
            arrivals: 1,
            streams: Streams::PerId,
            max_age: None,
        }])
        .unwrap();
        let config = || {
            Config::new(
                [1; 32],
                Some("127.0.0.1:0".parse().unwrap()),
                b"test/1".to_vec(),
                classes.clone(),
            )
        };
        let refused = |config: Config| {
            bound(config).err().map(|error| error.kind()) == Some(io::ErrorKind::InvalidInput)
        };
        assert!(refused(Config {
            streams: 0,
            ..config()
        }));
        assert!(refused(Config {
            idle: Duration::from_secs(u64::MAX / 2),
            ..config()
        }));
        for alpn in [Vec::new(), vec![b'a'; 256]] {
            assert!(refused(Config { alpn, ..config() }));
        }
        let other = Classes::new([ClassSpec {
            max_frame: 2,
            ..*classes.get(Class(0)).unwrap()
        }])
        .unwrap();
        let (elsewhere, _arrivals) = crate::arrivals(&other);
        let mismatched = Quic::bind(config(), elsewhere)
            .err()
            .map(|error| error.kind());
        assert_eq!(mismatched, Some(io::ErrorKind::InvalidInput));
        assert!(bound(config()).is_ok());
    }

    /// The address a peer without an address connected from has places of
    /// the peer's: with every place for other addresses taken, the peer's
    /// next run from it still takes one, and is read.
    #[test]
    fn a_peer_s_last_address_has_its_places() {
        let classes = Classes::new([ClassSpec {
            priority: 0,
            max_frame: 16,
            arrivals: 16,
            streams: Streams::PerId,
            max_age: None,
        }])
        .unwrap();
        let config =
            |secret, listen| Config::new(secret, listen, b"test/1".to_vec(), classes.clone());
        let (a, arrivals) = bound(config([1; 32], Some("127.0.0.1:0".parse().unwrap()))).unwrap();
        a.set_peers(vec![Peer {
            key: crate::public_key(&[2; 32]),
            address: None,
        }]);
        let run = || {
            let (b, _arrivals) = bound(config([2; 32], None)).unwrap();
            b.set_peers(vec![Peer {
                key: a.key(),
                address: Some(a.local_addr()),
            }]);
            b.send(a.key(), Class(0), 1, b"hello".to_vec()).unwrap();
            b
        };
        let arrived = || {
            smol::block_on(within(
                Duration::from_secs(30),
                arrivals.queue(Class(0)).recv(),
            ))
            .is_some_and(|incoming| incoming.is_ok())
        };
        let first = run();
        assert!(arrived(), "the first run was not read");
        let admission = &a.inner.admission;
        let strangers: Vec<_> = (0..8u8)
            .flat_map(|host| (0..8).map(move |_| std::net::Ipv4Addr::new(10, 0, host, 1)))
            .map(|from| admission.take(from.into()))
            .collect();
        assert!(strangers.iter().all(Option::is_some));
        assert!(admission.take("10.0.9.1".parse().unwrap()).is_none());
        drop(first);
        let _second = run();
        assert!(arrived(), "the peer's next run was held off");
    }
}
