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
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use event_listener::Event;
use quinn::VarInt;
use ring::rand::SecureRandom;

use crate::executor::{Closing, Driver, Spawner, driven};
use crate::queue;
use crate::tls::{self, Identity};
use crate::{Class, Classes, Inbox, Network, NodeKey, Refused, Table, listed, within};

mod admit;
mod ids;
mod own;
mod receive;
mod send;

pub use admit::{Admission, Handshakes, Place};
use own::server;
pub use own::{client_config, endpoint_config, server_config};
use receive::{Receiving, accept};
use send::Link;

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
/// How long the driver of a network dropped lets its peers hear the close.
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

/// A peer over QUIC: its key, and where it is dialed, if it can be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: NodeKey,
    /// Where the peer takes connections: this node dials it there, and
    /// writes to it only on that connection. A peer without one is written
    /// to on the connection it makes to this node.
    pub address: Option<SocketAddr>,
}

/// A node's endpoint.
pub struct Config {
    /// The node's secret seed: its key, and what its stateless-reset and
    /// connection-id keys are derived from.
    pub secret: [u8; 32],
    /// The ALPN protocol name, 1 to 255 bytes: the endpoint takes only a
    /// connection that names it, and its stateless-reset and connection-id
    /// keys are derived under it, so one secret's endpoints of different
    /// protocols have different keys.
    pub alpn: Vec<u8>,
    /// Where the node takes its peers' connections. A node without one
    /// takes none: it dials each peer that has an address as soon as the
    /// peer is listed, keeps the connection up, and reads what the peer
    /// sends on it; a peer without an address it cannot reach.
    pub listen: Option<SocketAddr>,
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
    /// A configuration with every default: [`IDLE`], no migration, 8,192
    /// streams a peer, and a stream finished after 10 s quiet.
    pub fn new(secret: [u8; 32], alpn: Vec<u8>, listen: Option<SocketAddr>) -> Self {
        Self {
            secret,
            alpn,
            listen,
            streams: STREAMS,
            quiet: QUIET,
            idle: IDLE,
            migration: false,
        }
    }

    /// Refuse what would panic, stall or never take a frame.
    fn check(&self) -> io::Result<()> {
        tls::check_alpn(&self.alpn)?;
        let refuse = |what: &str| Err(io::Error::new(io::ErrorKind::InvalidInput, what.to_owned()));
        if self.streams == 0 {
            return refuse("no stream a peer may send on");
        }
        if quinn::IdleTimeout::try_from(self.idle).is_err() {
            return refuse("an idle timeout QUIC cannot carry");
        }
        Ok(())
    }
}

/// The network over QUIC. Its tasks, quinn's included, run where the
/// caller polls its [`Driver`]. Dropping it closes every connection; its
/// driver lets the peers hear the close for up to 100 ms, then ends and
/// lets the socket go: await it (or join its thread) before binding the
/// address again.
pub struct Quic {
    inner: Arc<Inner>,
    /// Peers' connections accepted, on a node that listens.
    _accept: Option<smol::Task<()>>,
    /// Ends the driver, once it has run what it is sent.
    stop: smol::channel::Sender<Closing>,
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
    /// Bind `config.listen` and start accepting the listed peers; or,
    /// without it, bind any port and dial them. What they send goes to
    /// `inbox`, whose classes it sends ([`arrivals`](crate::arrivals)).
    /// It dials and reads only while the caller polls the [`Driver`].
    pub fn bind(config: Config, inbox: Inbox) -> io::Result<(Self, Driver)> {
        config.check()?;
        let classes = inbox.classes().clone();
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
        let accepting = Arc::new(transport(config.streams, config.idle));
        let server = config.listen.map(|_| {
            let mut server = server(&identity, tls::listed(&table), &config.alpn, accepting);
            server.migration(config.migration);
            server
        });
        let socket = match config.listen {
            Some(address) => UdpSocket::bind(address)?,
            None => any_port()?,
        };
        let (spawner, stop, driver) = driven();
        let endpoint = quinn::Endpoint::new(
            ids::endpoint(&config.secret, &config.alpn),
            server,
            socket,
            Arc::new(spawner.clone()),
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
                classes: classes.clone(),
                inbox,
                table: Arc::clone(&table),
                spawner: spawner.clone(),
            },
            table,
            links: Mutex::new(HashMap::new()),
            inbound: Arc::default(),
            admission: Arc::new(Admission::new(Handshakes::default())),
            classes,
            alpn: config.alpn,
            quiet: config.quiet,
            spawner,
        });
        let accept = listens
            .then(|| inner.spawner.spawn(accept(Arc::clone(&inner))))
            .flatten();
        let quic = Self {
            inner,
            _accept: accept,
            stop,
        };
        Ok((quic, driver))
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
        // The driver lets the peers hear the close, briefly, then ends.
        let endpoint = self.inner.endpoint.clone();
        let _ = self.stop.try_send(Box::pin(async move {
            within(CLOSING, endpoint.wait_idle()).await;
        }));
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
        let peers = listed(self.identity.key, peers, |peer| peer.key);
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
    fn send(&self, to: NodeKey, class: Class, id: u64, frame: Vec<u8>) -> Result<(), Refused> {
        self.inner.classes.check(class, frame.len())?;
        let links = self.inner.links.lock().expect("the links");
        let link = links.get(&to).ok_or(Refused::UnknownPeer)?;
        link.queue.send(class, id, frame)
    }

    fn lists(&self, peer: &NodeKey) -> bool {
        self.inner.configured(peer)
    }

    fn classes(&self) -> Classes {
        self.inner.classes.clone()
    }

    fn ready(&self, to: NodeKey, class: Class) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let links = self.inner.links.lock().expect("the links");
        queue::ready(links.get(&to).map(|link| &link.queue), class)
    }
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

    fn classes() -> Classes {
        Classes::new([ClassSpec {
            priority: 0,
            max_frame: 16,
            arrivals: 16,
            streams: Streams::PerId,
            max_age: None,
        }])
        .unwrap()
    }

    /// A node of `config` with arrival queues of its own, its driver on a
    /// thread of its own.
    fn bound(config: Config) -> io::Result<(Quic, Arrivals)> {
        let (inbox, arrivals) = crate::arrivals(&classes());
        let (quic, driver) = Quic::bind(config, inbox)?;
        std::thread::spawn(|| smol::block_on(driver));
        Ok((quic, arrivals))
    }

    #[test]
    fn configuration_that_takes_no_frame_is_refused() {
        let config = || {
            Config::new(
                [1; 32],
                b"test/1".to_vec(),
                Some("127.0.0.1:0".parse().unwrap()),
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
        assert!(bound(config()).is_ok());
    }

    /// With its driver gone, a network starts no task and panics nowhere:
    /// a send to any peer is `Closed`.
    #[test]
    fn a_network_whose_driver_is_gone_refuses_closed() {
        let (inbox, _arrivals) = crate::arrivals(&classes());
        let listen = Some("127.0.0.1:0".parse().unwrap());
        let (quic, driver) =
            Quic::bind(Config::new([1; 32], b"test/1".to_vec(), listen), inbox).unwrap();
        drop(driver);
        let (addressed, unaddressed) = ([2; 32], [3; 32]);
        let peers = || {
            vec![
                Peer {
                    key: addressed,
                    address: Some("127.0.0.1:9".parse().unwrap()),
                },
                Peer {
                    key: unaddressed,
                    address: None,
                },
            ]
        };
        quic.set_peers(peers());
        for key in [addressed, unaddressed] {
            assert_eq!(
                quic.send(key, Class(0), 0, b"x".to_vec()),
                Err(Refused::Closed)
            );
        }
        quic.set_peers(peers());
    }

    /// The address a peer without an address connected from has places of
    /// the peer's: with every place for other addresses taken, the peer's
    /// next run from it still takes one, and is read.
    #[test]
    fn a_peer_s_last_address_has_its_places() {
        let config = |secret, listen| Config::new(secret, b"test/1".to_vec(), listen);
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
