//! The sending side: a link per peer, which dials it, or takes the
//! connection a peer without an address makes, and writes its queued
//! frames, each class and id on a stream of its own.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use event_listener::Event;
use smol::future::FutureExt;
use smol::stream::StreamExt;

use super::executor::{Spawner, Tasks};
use super::receive::Receiving;
use super::{
    CRYPTO_ERRORS, DIAL, FRAME_STREAMS, HEADER, IDLE, Inbound, Inner, MAX_BACKOFF, MIN_BACKOFF,
    SETTLED, code, within,
};
use crate::{Budgets, Class, Classes, Hold, NodeKey, Peer, Streams};

/// A frame on its way, holding its bytes in its peer's queue until it is
/// written or lost.
pub(super) struct Outgoing {
    pub(super) class: Class,
    pub(super) stream: u64,
    pub(super) frame: Vec<u8>,
    pub(super) _held: Hold,
    pub(super) queued: Instant,
}

/// The sending side to one peer: its queue, and the task that reaches it
/// and writes.
pub(super) struct Link {
    pub(super) peer: Peer,
    pub(super) frames: smol::channel::Sender<Outgoing>,
    /// The bytes its queued frames hold, per class.
    pub(super) queued: Arc<Budgets>,
    /// The connection this node holds to the peer, while it does.
    pub(super) connection: Arc<Mutex<Option<quinn::Connection>>>,
    /// The name the peer last dialed in with.
    pub(super) incarnation: Option<String>,
    /// For a peer without an address: what wakes the link once the peer's
    /// connection into this node arrives.
    pub(super) arrived: Option<Arc<Event>>,
    /// None for a peer neither side can reach: its queue takes nothing.
    task: Option<smol::Task<()>>,
}

impl Link {
    pub(super) fn spawn(inner: &Inner, peer: Peer) -> Self {
        let connection = Arc::default();
        let (frames, queued) = smol::channel::unbounded();
        let arrived = (peer.address.is_none() && inner.listens).then(|| Arc::new(Event::new()));
        let path = match (peer.address, &arrived) {
            (Some(address), _) => Some(Path::Dial {
                address,
                client: super::client(
                    &inner.identity,
                    &inner.alpn,
                    peer.key,
                    Arc::clone(&inner.dialing),
                    inner.listens,
                ),
                name: inner.name(&peer.key),
            }),
            (None, Some(arrived)) => Some(Path::Answer {
                inbound: Arc::clone(&inner.inbound),
                arrived: Arc::clone(arrived),
            }),
            (None, None) => None,
        };
        let task = path.map(|path| {
            let held = Arc::clone(&connection);
            let linking = Linking {
                endpoint: inner.endpoint.clone(),
                key: peer.key,
                reads: (!inner.listens).then(|| inner.receiving.clone()),
                classes: inner.classes.clone(),
                quiet: inner.quiet,
                spawner: inner.spawner.clone(),
            };
            let run = async move {
                match path {
                    Path::Dial {
                        address,
                        client,
                        name,
                    } => linking.dial(address, client, name, queued, held).await,
                    Path::Answer { inbound, arrived } => {
                        linking.answer(&inbound, &arrived, queued).await
                    }
                }
            };
            inner
                .spawner
                .spawn(run)
                .expect("the network's executor runs while it is open")
        });
        Self {
            peer,
            frames,
            queued: Budgets::with(
                inner
                    .classes
                    .iter()
                    .map(|(class, _)| inner.classes.queue(class))
                    .collect(),
            ),
            connection,
            incarnation: None,
            arrived,
            task,
        }
    }

    /// Whether the link still reaches for its peer, or never could.
    pub(super) fn running(&self) -> bool {
        self.task.as_ref().is_none_or(|task| !task.is_finished())
    }
}

/// How a link reaches its peer.
enum Path {
    /// The peer's address: this node dials it, pinned to its key, with
    /// `name`.
    Dial {
        address: SocketAddr,
        client: quinn::ClientConfig,
        name: String,
    },
    /// No address: this node writes on the connection the peer makes to
    /// it, woken by `arrived` when one comes.
    Answer {
        inbound: Arc<Mutex<Inbound>>,
        arrived: Arc<Event>,
    },
}

/// How a dial ended.
enum Dialed {
    Connected(quinn::Connection),
    /// Refused, unanswered or lost: tried again after a backoff.
    Failed,
    /// The address cannot be dialed: the link is down for good.
    Never,
}

/// What a link reaches its peer and writes with.
struct Linking {
    endpoint: quinn::Endpoint,
    key: NodeKey,
    /// On a node that takes no connection: what reads the peer's streams
    /// on this node's dials, which it makes and keeps up with nothing to
    /// send, as its peer can reach it on no other.
    reads: Option<Receiving>,
    classes: Classes,
    quiet: Duration,
    spawner: Spawner,
}

impl Linking {
    /// Write on each connection the peer makes to this node, the latest
    /// first. Frames handed to one are lost with it; the next connection
    /// takes the rest.
    async fn answer(
        self,
        inbound: &Mutex<Inbound>,
        arrived: &Event,
        queued: smol::channel::Receiver<Outgoing>,
    ) {
        let mut next = None;
        loop {
            if next.is_none() {
                let Ok(frame) = queued.recv().await else {
                    return;
                };
                next = Some(frame);
            }
            let connection = answered(inbound, arrived, &self.key).await;
            self.write(&connection, &mut next, &queued).await;
        }
    }

    /// Dial the peer at `address` whenever there is something to send, or
    /// always on a node that takes no connection, and write to it until
    /// the connection closes.
    async fn dial(
        self,
        address: SocketAddr,
        client: quinn::ClientConfig,
        name: String,
        queued: smol::channel::Receiver<Outgoing>,
        held: Arc<Mutex<Option<quinn::Connection>>>,
    ) {
        // A node that takes no connection keeps redialing a peer that
        // refuses it, as nothing else would bring it back: past a few
        // refusals, as rarely as an idle connection closes.
        let most = if self.reads.is_some() {
            IDLE
        } else {
            MAX_BACKOFF
        };
        let mut next = None;
        let mut backoff = MIN_BACKOFF;
        let mut reading = Tasks::default();
        loop {
            if next.is_none() && self.reads.is_none() {
                let Ok(frame) = queued.recv().await else {
                    return;
                };
                next = Some(frame);
            }
            let connection = match self.connect(address, &client, &name).await {
                Dialed::Connected(connection) => connection,
                Dialed::Failed => {
                    back_off(&mut backoff, MAX_BACKOFF).await;
                    continue;
                }
                Dialed::Never => return,
            };
            if let Some(receiving) = &self.reads {
                let (receiving, connection, key) =
                    (receiving.clone(), connection.clone(), self.key);
                let read = async move { receiving.read(connection, key).await };
                if !reading.spawn(&self.spawner, read) {
                    return;
                }
            }
            *held.lock().expect("the connection") = Some(connection.clone());
            let connected = Instant::now();
            self.write(&connection, &mut next, &queued).await;
            *held.lock().expect("the connection") = None;
            if refused(&connection) {
                // The peer took the handshake, then refused this node:
                // dialing again at once would only be refused again.
                tracing::debug!(%address, "a peer refused this node");
                back_off(&mut backoff, most).await;
            } else if connected.elapsed() < SETTLED {
                // Closed as soon as made: a handshake a frame would cost.
                back_off(&mut backoff, MAX_BACKOFF).await;
            } else {
                backoff = MIN_BACKOFF;
            }
        }
    }

    async fn connect(
        &self,
        address: SocketAddr,
        client: &quinn::ClientConfig,
        name: &str,
    ) -> Dialed {
        let dialed = self.endpoint.connect_with(client.clone(), address, name);
        let connecting = match dialed {
            Ok(connecting) => connecting,
            Err(error) => {
                tracing::warn!(%address, %error, "cannot dial a peer");
                return Dialed::Never;
            }
        };
        let timed_out = Err(quinn::ConnectionError::TimedOut);
        match within(DIAL, connecting).await.unwrap_or(timed_out) {
            Ok(connection) => Dialed::Connected(connection),
            Err(error) => {
                tracing::debug!(%address, %error, "dial failed");
                Dialed::Failed
            }
        }
    }

    /// Write queued frames on `connection` until it closes. A
    /// frame taken but not yet handed to a stream stays in `next`, for the
    /// next connection. A frame of a class with an age, taken once it has
    /// waited longer, is dropped. One handed to a connection that outlives
    /// a cut is QUIC's to deliver, and may still arrive late, after the
    /// cut heals.
    async fn write(
        &self,
        connection: &quinn::Connection,
        next: &mut Option<Outgoing>,
        queued: &smol::channel::Receiver<Outgoing>,
    ) {
        enum Event {
            Frame(Outgoing),
            Sweep,
            Done,
        }
        let mut streams: HashMap<(Class, u64), Writer> = HashMap::new();
        // Writers finishing their quiet streams. A new stream for the same
        // id opens only once its old one is finished and the peer has it
        // all.
        let mut retiring: HashMap<(Class, u64), smol::Task<()>> = HashMap::new();
        let every = (self.quiet / 2).max(Duration::from_millis(1));
        let mut sweep = smol::Timer::interval(every);
        let mut swept = Instant::now();
        // Per class, so one class's large frames never hold another's.
        let singles: Vec<Arc<smol::lock::Semaphore>> = self
            .classes
            .iter()
            .map(|_| Arc::new(smol::lock::Semaphore::new(FRAME_STREAMS)))
            .collect();
        let mut sending = Tasks::default();
        loop {
            // Swept on time even while frames never stop coming.
            if swept.elapsed() >= every {
                retire(&mut streams, &mut retiring, self.quiet);
                swept = Instant::now();
            }
            let frame = match next.take() {
                Some(frame) => frame,
                None => {
                    let frame = async {
                        match queued.recv().await {
                            Ok(frame) => Event::Frame(frame),
                            Err(_) => Event::Done,
                        }
                    };
                    let closed = async {
                        connection.closed().await;
                        Event::Done
                    };
                    let swept = async {
                        sweep.next().await;
                        Event::Sweep
                    };
                    match frame.or(closed).or(swept).await {
                        Event::Frame(frame) => frame,
                        Event::Sweep => continue,
                        Event::Done => return,
                    }
                }
            };
            let spec = self
                .classes
                .get(frame.class)
                .expect("a class `send` checked");
            if spec.max_age.is_some_and(|age| frame.queued.elapsed() > age) {
                continue;
            }
            if connection.close_reason().is_some() {
                *next = Some(frame);
                return;
            }
            let priority = spec.priority;
            if spec.streams == Streams::PerFrame {
                let connection = connection.clone();
                let single = Arc::clone(&singles[usize::from(frame.class)]);
                let sent = async move {
                    let _permit = single.acquire().await;
                    let _ = write_single(&connection, frame, priority).await;
                };
                if !sending.spawn(&self.spawner, sent) {
                    return;
                }
                continue;
            }
            let key = (frame.class, frame.stream);
            let frame = match streams.get_mut(&key) {
                Some(writer) => match writer.frames.try_send(frame) {
                    Ok(()) => {
                        writer.last = Instant::now();
                        continue;
                    }
                    // The stream failed: the frame goes on a new one.
                    Err(error) => error.into_inner(),
                },
                None => frame,
            };
            let previous = retiring.remove(&key);
            let Some(writer) = Writer::spawn(
                &self.spawner,
                connection.clone(),
                (frame.class, priority),
                frame.stream,
                previous,
            ) else {
                return;
            };
            let _ = writer.frames.try_send(frame);
            streams.insert(key, writer);
        }
    }
}

/// The open connection peer `key` made into this node, once there is one.
async fn answered(inbound: &Mutex<Inbound>, arrived: &Event, key: &NodeKey) -> quinn::Connection {
    loop {
        // Listening before the look, so a connection that arrives after
        // it still wakes this.
        let listener = arrived.listen();
        let open = inbound.lock().expect("the inbound connections").open(key);
        if let Some(connection) = open {
            return connection;
        }
        listener.await;
    }
}

/// Wait `backoff`, then double it, up to `most`.
async fn back_off(backoff: &mut Duration, most: Duration) {
    smol::Timer::after(*backoff).await;
    *backoff = (*backoff * 2).min(most);
}

/// Whether the peer closed `connection` refusing this node: a TLS alert
/// (its key was not taken), or the peer no longer configuring it.
fn refused(connection: &quinn::Connection) -> bool {
    match connection.close_reason() {
        Some(quinn::ConnectionError::ConnectionClosed(close)) => {
            CRYPTO_ERRORS.contains(&u64::from(close.error_code))
        }
        Some(quinn::ConnectionError::ApplicationClosed(close)) => {
            close.error_code == code::UNCONFIGURED
        }
        _ => false,
    }
}

/// Retire the writers of streams quiet for `quiet`: each writes what it
/// still holds, then finishes its stream, so the peer can grant another.
fn retire(
    streams: &mut HashMap<(Class, u64), Writer>,
    retiring: &mut HashMap<(Class, u64), smol::Task<()>>,
    quiet: Duration,
) {
    retiring.retain(|_, task| !task.is_finished());
    let now = Instant::now();
    let quieted = streams.extract_if(|_, writer| now.duration_since(writer.last) >= quiet);
    // Dropping its sender ends a writer's queue once drained.
    retiring.extend(quieted.map(|(key, writer)| (key, writer.task)));
}

/// A long-lived stream's writer, and when it was last handed a frame.
struct Writer {
    frames: smol::channel::Sender<Outgoing>,
    task: smol::Task<()>,
    last: Instant,
}

impl Writer {
    /// A writer for a new stream, opened once `previous`, the last stream
    /// for the same id, is finished and all acknowledged.
    /// `class` is the stream's class and its priority.
    fn spawn(
        spawner: &Spawner,
        connection: quinn::Connection,
        class: (Class, i32),
        stream: u64,
        previous: Option<smol::Task<()>>,
    ) -> Option<Self> {
        let (frames, queued) = smol::channel::unbounded::<Outgoing>();
        let task = spawner.spawn(async move {
            if let Some(previous) = previous {
                previous.await;
            }
            let written = async {
                let mut send = open(&connection, class, stream).await?;
                while let Ok(frame) = queued.recv().await {
                    write_frame(&mut send, &frame.frame).await.ok()?;
                }
                send.finish().ok()?;
                send.stopped().await.ok()?;
                Some(())
            };
            if written.await.is_none() {
                // Release what is queued here: the next frame for this
                // stream opens another.
                queued.close();
                while queued.try_recv().is_ok() {}
            }
        });
        Some(Self {
            frames,
            task: task?,
            last: Instant::now(),
        })
    }
}

/// A new stream for frames of `class` with id `stream`: sent by the
/// class's priority, its header written.
async fn open(
    connection: &quinn::Connection,
    (class, priority): (Class, i32),
    stream: u64,
) -> Option<quinn::SendStream> {
    let mut send = connection.open_uni().await.ok()?;
    send.set_priority(priority).ok()?;
    let mut header = [0u8; HEADER];
    header[0] = class.0;
    header[1..].copy_from_slice(&stream.to_be_bytes());
    send.write_all(&header).await.ok()?;
    Some(send)
}

async fn write_frame(send: &mut quinn::SendStream, frame: &[u8]) -> Result<(), quinn::WriteError> {
    let length = u32::try_from(frame.len()).expect("a frame within its class's bound");
    send.write_all(&length.to_be_bytes()).await?;
    send.write_all(frame).await
}

/// A frame on a stream of its own, sent by `priority`, held until the peer
/// has it all.
async fn write_single(
    connection: &quinn::Connection,
    frame: Outgoing,
    priority: i32,
) -> Option<()> {
    let mut send = open(connection, (frame.class, priority), frame.stream).await?;
    write_frame(&mut send, &frame.frame).await.ok()?;
    send.finish().ok()?;
    drop(frame);
    send.stopped().await.ok()?;
    Some(())
}
