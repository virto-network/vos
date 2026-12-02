//! The node API over QUIC: an endpoint of its own on its own thread, the
//! client's key checked at the handshake against the node's `gateways`,
//! one request a bidirectional stream.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use quinn::VarInt;
use vnet::quic::{Admission, Handshakes};
use vnet::{Runner, Spawner};
use vos_api::{Event, FrameError, Framing, Kind, Reader, Requests, error_frame, frame};

use super::{Api, LargePlace};
use crate::timeout;

/// A connection quiet this long closes.
const IDLE: Duration = Duration::from_secs(30);
/// What one stream may have in flight unread: an install's body arrives
/// in windows of it.
const STREAM_WINDOW: u32 = 1 << 20;
/// The code a stream is stopped or reset with.
const STOPPED: VarInt = VarInt::from_u32(0);
/// The code a connection past the node's bound is closed with.
const FULL: VarInt = VarInt::from_u32(1);

/// The API's QUIC endpoint, served until dropped.
pub(crate) struct Served {
    endpoint: quinn::Endpoint,
    _accept: smol::Task<()>,
    /// Dropped last: it stops the endpoint's thread.
    _runner: Runner,
}

impl Served {
    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"");
    }
}

/// What the endpoint serves with.
pub(crate) struct Limits {
    pub(crate) connections: usize,
    pub(crate) in_flight: usize,
    pub(crate) deadline: Duration,
}

/// Bind `listen` for the node whose secret seed is `secret`, taking the
/// clients whose keys `gateways` lists.
pub(crate) fn serve(
    api: Arc<Api>,
    secret: &[u8; 32],
    listen: SocketAddr,
    gateways: Vec<[u8; 32]>,
    limits: Limits,
) -> std::io::Result<Served> {
    let gateways: HashSet<[u8; 32]> = gateways.into_iter().collect();
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(
            u32::try_from(limits.in_flight).unwrap_or(u32::MAX),
        ))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(IDLE).expect("an idle timeout QUIC can carry"),
        ))
        .keep_alive_interval(None)
        .datagram_receive_buffer_size(None);
    let server = vnet::quic::server_config(
        secret,
        vos_api::ALPN,
        move |key| gateways.contains(key),
        Arc::new(transport),
    );
    let socket = std::net::UdpSocket::bind(listen)?;
    let runner = Runner::start()?;
    let endpoint = quinn::Endpoint::new(
        vnet::quic::endpoint_config(secret, vos_api::ALPN),
        Some(server),
        socket,
        Arc::new(runner.spawner()),
    )?;
    let spawner = runner.spawner();
    let accept = spawner
        .spawn(accept(api, endpoint.clone(), spawner.clone(), limits))
        .expect("the endpoint's executor runs");
    Ok(Served {
        endpoint,
        _accept: accept,
        _runner: runner,
    })
}

/// Serve the clients that connect to `endpoint`. Its handshakes are
/// bounded as a vnet endpoint's ([`Admission`]'s defaults): the gateways
/// are keys, not addresses, so every address shares the total; each
/// handshake has the time a listed address has.
async fn accept(api: Arc<Api>, endpoint: quinn::Endpoint, spawner: Spawner, limits: Limits) {
    let limits = Arc::new(limits);
    let open = Arc::new(AtomicUsize::new(0));
    let mut handshakes = Handshakes::default();
    handshakes.unlisted_deadline = handshakes.deadline;
    let admission = Arc::new(Admission::new(handshakes));
    while let Some(incoming) = endpoint.accept().await {
        // A client proves its address first, so a flood from addresses
        // that are not its sender's holds no handshake.
        if !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let Some(place) = admission.take(incoming.remote_address().ip()) else {
            incoming.refuse();
            continue;
        };
        let (api, limits, streams) = (Arc::clone(&api), Arc::clone(&limits), spawner.clone());
        let (open, deadline) = (Arc::clone(&open), place.deadline());
        let Some(task) = spawner.spawn(async move {
            let connection = match timeout(deadline, async { incoming.await }).await {
                Some(Ok(connection)) => connection,
                failed => {
                    if let Some(Err(error)) = failed {
                        tracing::debug!(%error, "an API client's handshake failed");
                    }
                    // A failed handshake holds its place a while.
                    place.keep().await;
                    return;
                }
            };
            drop(place);
            // Past the connections allowed, one is closed once it shook
            // hands: a listed client's, as the handshake checked its key.
            let Some(_place) = crate::Held::take(Arc::clone(&open), limits.connections) else {
                connection.close(FULL, b"");
                return;
            };
            while let Ok((send, receive)) = connection.accept_bi().await {
                let api = Arc::clone(&api);
                let deadline = limits.deadline;
                if let Some(task) = streams.spawn(request(api, send, receive, deadline)) {
                    task.detach();
                }
            }
        }) else {
            return;
        };
        task.detach();
    }
}

/// One stream's request and its answer.
async fn request(
    api: Arc<Api>,
    mut send: quinn::SendStream,
    mut receive: quinn::RecvStream,
    deadline: Duration,
) {
    let mut reader = Reader::requests(Framing::Quic, Requests::All);
    // The stream's deadline runs from its accept, not its first bytes.
    let until = Instant::now() + deadline;
    // The request's place among the large bodies, if it is large: past
    // them, it is answered `Unavailable` before its body is read.
    let mut large = None;
    let event = loop {
        if let Some(event) = reader.event() {
            break event;
        }
        if large.is_none()
            && let Some(places) = api.large_places(&reader, Framing::Quic)
        {
            match places.try_take() {
                Some(place) => large = Some(place),
                None => {
                    let _ = receive.stop(STOPPED);
                    let bytes = error_frame(Framing::Quic, 0, FrameError::Unavailable);
                    if send.write_all(&bytes).await.is_ok() {
                        let _ = send.finish();
                    }
                    return;
                }
            }
        }
        let left = until.saturating_duration_since(Instant::now());
        let read = match timeout(left, receive.read_chunk(usize::MAX, true)).await {
            Some(read) => read,
            // Past its deadline: no answer, the stream reset.
            None => {
                let _ = receive.stop(STOPPED);
                let _ = send.reset(STOPPED);
                return;
            }
        };
        match read {
            Ok(Some(chunk)) => reader.push(&chunk.bytes),
            Ok(None) => match reader.finish() {
                Some(event) => break event,
                // An empty stream: nothing to answer.
                None => return,
            },
            Err(_) => return,
        }
    };
    let _ = receive.stop(STOPPED);
    let bytes = match event {
        Event::Frame(request) => {
            let kind = Kind::from_u16(request.kind).expect("the reader's kinds");
            let runtime = Arc::clone(&api.inner.runtime);
            let large = large.take().map(|place| Box::new(place) as LargePlace);
            // On the node's thread, as every request is handled.
            let answer = runtime
                .spawn(async move { api.handle(kind, request.mark, request.body, large).await })
                .await;
            frame(Framing::Quic, request.kind, 0, &answer)
        }
        Event::Error { error, .. } => error_frame(Framing::Quic, 0, error),
    };
    if send.write_all(&bytes).await.is_ok() {
        let _ = send.finish();
    }
}
