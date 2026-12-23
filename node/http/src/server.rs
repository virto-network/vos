//! The HTTP/1.1 server: requests with `Content-Length` bodies over
//! keep-alive connections, plain or in TLS. `hyper` reads the requests and
//! frames the answers; what a connection, a request and a body may take,
//! and what is answered from a head alone, is decided here.

mod timed;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::StatusCode;
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, EXPECT, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::time::timeout;

use self::timed::Timed;
use crate::request::{Large, MAX_HEAD, Request, Response, Slot};

/// What one connection may take.
#[derive(Clone)]
pub struct Limits {
    /// The most a body may hold, checked against its `Content-Length`
    /// before it is read.
    pub body: usize,
    /// The most an install's body (a `POST` to a path ending in
    /// `/install`) may hold, in place of `body`.
    pub install: usize,
    /// The most a credentialed call's body (a `POST` to a path ending in
    /// `/credentialed`) may hold, in place of `body`.
    pub credentialed: usize,
    /// How long a connection may wait for its next bytes.
    pub idle: Duration,
    /// How long one request may take to arrive, head and body, from its
    /// first byte: a client that trickles bytes cannot hold a connection.
    pub request: Duration,
    /// How long an answer may take to leave: a client that takes it slowly
    /// cannot hold a connection either.
    pub answer: Duration,
    /// The most connections at once; more are closed on accept.
    pub connections: usize,
    /// The most install bodies past `body` held at once, from every
    /// connection: past them, a request is answered 503 from its head,
    /// its body unread.
    pub large: usize,
    /// The same for credentialed calls' bodies past `body`, apart from the
    /// installs': a proof of any size takes no install's place.
    pub credentialed_large: usize,
}

/// Bodies past `body` held at once, unless a server says otherwise.
pub const LARGE: usize = 4;
/// Credentialed calls' bodies past `body` held at once, unless a server
/// says otherwise: about 100 MiB of them at their largest.
pub const CREDENTIALED_LARGE: usize = 64;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub type Handler = Arc<dyn Fn(Request) -> BoxFuture<Response> + Send + Sync>;

/// A request's answer from its head, before its body is read (`body` is
/// empty, `peer` set), or `None` to read the body and run the handler:
/// a refusal whose answer never depends on the body.
pub type Head = Arc<dyn Fn(&Request) -> Option<Response> + Send + Sync>;

/// What a connection from an address holds while it lasts, or `None` to
/// close it on accept: a limit per address.
pub type Admit = Arc<dyn Fn(SocketAddr) -> Option<Box<dyn Send>> + Send + Sync>;

/// How long a client has to finish its TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// What a server runs with besides its listener.
#[derive(Clone)]
pub struct Serve {
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub handler: Handler,
    pub limits: Limits,
    pub admit: Option<Admit>,
    pub head: Option<Head>,
}

/// Accept connections on `listener` and answer each request with the
/// handler, each connection a task on the runtime, until the listener
/// fails or `stop` resolves; then end every connection before returning.
/// With TLS, each connection is in TLS.
pub async fn serve(listener: TcpListener, serve: Serve, stop: impl Future<Output = ()>) {
    let mut connections = Vec::new();
    tokio::select! {
        () = accept(listener, serve, &mut connections) => {}
        () = stop => {}
    }
    for connection in connections {
        connection.abort();
        let _ = connection.await;
    }
}

async fn accept(
    listener: TcpListener,
    serve: Serve,
    connections: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    let open = Arc::new(AtomicUsize::new(0));
    let large = Arc::new(AtomicUsize::new(0));
    let credentialed = Arc::new(AtomicUsize::new(0));
    let acceptor = serve.tls.clone().map(tokio_rustls::TlsAcceptor::from);
    while let Ok((stream, peer)) = listener.accept().await {
        // An answer goes as soon as it is written, not once the client
        // acknowledges what went before it.
        let _ = stream.set_nodelay(true);
        connections.retain(|connection| !connection.is_finished());
        let Some(slot) = Slot::take(&open, serve.limits.connections) else {
            continue;
        };
        let admitted = match &serve.admit {
            Some(admit) => match admit(peer) {
                Some(held) => Some(held),
                None => continue,
            },
            None => None,
        };
        let shared = Shared {
            handler: Arc::clone(&serve.handler),
            head: serve.head.clone(),
            limits: serve.limits.clone(),
            large: Arc::clone(&large),
            credentialed: Arc::clone(&credentialed),
        };
        let acceptor = acceptor.clone();
        connections.push(tokio::spawn(async move {
            let _slot = slot;
            let _admitted = admitted;
            let served = match acceptor {
                Some(acceptor) => match timeout(HANDSHAKE, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => connection(stream, peer, &shared).await,
                    Ok(Err(error)) => Err(error),
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "a slow TLS handshake",
                    )),
                },
                None => connection(stream, peer, &shared).await,
            };
            if let Err(error) = served {
                // With its cause, which `hyper`'s own text leaves out.
                tracing::debug!("an HTTP connection ended: {error:?}");
            }
        }));
    }
}

/// What every connection of a server shares.
struct Shared {
    handler: Handler,
    head: Option<Head>,
    limits: Limits,
    /// The large bodies held now: installs', and credentialed calls'.
    large: Arc<AtomicUsize>,
    credentialed: Arc<AtomicUsize>,
}

/// The most header lines a request may hold.
const MAX_HEADERS: usize = 32;

/// Answer each request on a connection, until the client or an answer
/// closes it. `hyper` itself refuses what is not HTTP/1 (400, or nothing
/// to HTTP/2) and a head past its limits (431).
async fn connection(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    peer: SocketAddr,
    shared: &Shared,
) -> std::io::Result<()> {
    let arrived = AtomicBool::new(false);
    let stream = Timed::new(stream, &shared.limits, &arrived);
    let service = service_fn(|request| answer(request, peer, shared, &arrived));
    http1::Builder::new()
        // A client that shuts its side after a request is answered.
        .half_close(true)
        .auto_date_header(false)
        .max_headers(MAX_HEADERS)
        .max_header_size(MAX_HEAD)
        .serve_connection(stream, service)
        .await
        .map_err(std::io::Error::other)
}

/// A request's answer. One decided from its head leaves a large body
/// unread, or one the client waits to be asked for, and the connection
/// closes with it. `arrived` is set once the request has arrived whole.
async fn answer(
    request: hyper::Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared,
    arrived: &AtomicBool,
) -> hyper::Result<Answer> {
    let (head, body) = request.into_parts();
    // Bodies come with a length: chunked ones are not read.
    let Some(length) = body.size_hint().exact() else {
        return Ok(refusal(411));
    };
    let continues = head
        .headers
        .get(EXPECT)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"));
    let mut request = Request {
        method: head.method.to_string(),
        path: head.uri.to_string(),
        headers: head
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
            .collect(),
        body: Vec::new(),
        peer: Some(peer),
        large: None,
    };
    let limits = &shared.limits;
    let post = |end: &str| request.method == "POST" && request.path.ends_with(end);
    let (limit, pool) = if post("/install") {
        (limits.install, Some((&shared.large, limits.large)))
    } else if post("/credentialed") {
        let pool = (&shared.credentialed, limits.credentialed_large);
        (limits.credentialed, Some(pool))
    } else {
        (limits.body, None)
    };
    if length > limit as u64 {
        return Ok(refusal(413));
    }
    let large = length > limits.body as u64;
    if let Some(answer) = shared.head.as_ref().and_then(|head| head(&request)) {
        if length > 0 && (large || continues) {
            return Ok(last(answer));
        }
        read(body).await?;
        arrived.store(true, Ordering::Relaxed);
        return Ok(sent(answer));
    }
    request.large = match pool.filter(|_| large) {
        Some((held, most)) => match Slot::take(held, most) {
            Some(place) => Some(Large { _place: place }),
            None => return Ok(refusal(503)),
        },
        None => None,
    };
    request.body = read(body).await?;
    arrived.store(true, Ordering::Relaxed);
    Ok(sent((shared.handler)(request).await))
}

/// A body, whole. A client that waits to be asked for it is told to go on.
async fn read(mut body: Incoming) -> hyper::Result<Vec<u8>> {
    let mut whole = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            whole.extend_from_slice(&data);
        }
    }
    Ok(whole)
}

type Answer = hyper::Response<Full<Bytes>>;

/// An answer as it is sent, its length said to a `HEAD` too.
fn sent(response: Response) -> Answer {
    let length = response.body.len();
    let mut answer = Answer::new(Full::new(Bytes::from(response.body)));
    *answer.status_mut() =
        StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let headers = answer.headers_mut();
    headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    answer
}

/// An answer after which the connection closes.
fn last(response: Response) -> Answer {
    let mut answer = sent(response);
    answer
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    answer
}

/// A refusal with no body, after which the connection closes: the
/// request's is left unread.
fn refusal(status: u16) -> Answer {
    last(Response::new(status, Vec::new()))
}
