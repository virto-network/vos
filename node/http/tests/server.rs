//! The server on a socket, as its clients see it: what it refuses and how
//! the connection goes on, how long it waits, and that every answer says
//! its length.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use vos_http::{Admit, Handler, Head, Limits, MAX_HEAD, Request, Response, Serve, serve};

/// The most a body holds here, an install's included.
const BODY: usize = 1 << 10;
const INSTALL: usize = 8 << 20;
/// How long a hurried server waits for bytes, and for a request to arrive
/// or an answer to leave.
const IDLE: Duration = Duration::from_secs(1);
const DEADLINE: Duration = Duration::from_secs(2);
/// An answer larger than what the two sockets hold between them.
const LARGE: usize = 64 << 20;
/// What a loaded host may add to either before a test fails.
const LATE: Duration = Duration::from_secs(5);

/// A server on a port of its own, how many requests its handler ran, and
/// what each of its connections holds a count of while it lasts.
struct Server {
    address: SocketAddr,
    open: Arc<()>,
    handled: Arc<AtomicUsize>,
    _runtime: tokio::runtime::Runtime,
}

/// The handler: `/slow` is answered past a hurried server's deadline,
/// `/large` with [`LARGE`] bytes, `/none` with none, any other path with
/// itself and the body's length.
async fn answer(request: Request) -> Response {
    if request.path == "/large" {
        return Response::new(200, vec![0; LARGE]);
    }
    if request.path == "/none" {
        return Response::not_found();
    }
    if request.path == "/slow" {
        tokio::time::sleep(DEADLINE + IDLE / 4).await;
    }
    let echoed = format!("{} {} {}", request.method, request.path, request.body.len());
    Response::new(200, echoed.into_bytes())
}

impl Server {
    /// One that waits long past any test here.
    fn start() -> Self {
        Self::with(IDLE * 60, DEADLINE * 60, None)
    }

    /// One that waits [`IDLE`] and [`DEADLINE`]: for the tests of its waits
    /// alone, as a loaded host may stall any other past them.
    fn hurried() -> Self {
        Self::with(IDLE, DEADLINE, None)
    }

    /// One that answers from their heads the requests `head` refuses.
    fn refusing(head: Head) -> Self {
        Self::with(IDLE * 60, DEADLINE * 60, Some(head))
    }

    fn with(idle: Duration, deadline: Duration, head: Option<Head>) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let address = listener.local_addr().unwrap();
        let handled = Arc::new(AtomicUsize::new(0));
        let handler: Handler = {
            let handled = Arc::clone(&handled);
            Arc::new(move |request| {
                handled.fetch_add(1, Ordering::SeqCst);
                Box::pin(answer(request))
            })
        };
        let open = Arc::new(());
        let admit: Admit = {
            let open = Arc::clone(&open);
            Arc::new(move |_| Some(Box::new(Arc::clone(&open))))
        };
        let limits = Limits {
            body: BODY,
            install: INSTALL,
            credentialed: BODY,
            idle,
            request: deadline,
            answer: deadline,
            connections: 16,
            large: 1,
            credentialed_large: 1,
        };
        runtime.spawn(serve(
            listener,
            Serve {
                tls: None,
                handler,
                limits,
                admit: Some(admit),
                head,
            },
            std::future::pending(),
        ));
        Self {
            address,
            open,
            handled,
            _runtime: runtime,
        }
    }

    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.address).unwrap();
        stream.set_read_timeout(Some(LATE * 2)).unwrap();
        stream
    }

    /// What the server sends for `bytes`, a client's whole sending, until
    /// it closes the connection.
    fn exchange(&self, bytes: &[u8]) -> Vec<Answer> {
        let mut stream = self.connect();
        stream.write_all(bytes).unwrap();
        closed(&mut stream)
    }

    /// The connections it has open. The server holds one count to give
    /// each its own, and so does the test.
    fn open(&self) -> usize {
        Arc::strong_count(&self.open) - 2
    }

    fn handled(&self) -> usize {
        self.handled.load(Ordering::SeqCst)
    }
}

/// An answer as it was sent.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    /// Whether it says the connection closes.
    close: bool,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }
}

/// The next answer among `sent`, taken from it, if it is there whole. Each
/// says its length, a `100 Continue` apart.
fn next(sent: &mut Vec<u8>) -> Option<Answer> {
    let end = sent.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let head = std::str::from_utf8(&sent[..end])
        .unwrap()
        .to_ascii_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let field = |name: &str| {
        head.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    };
    let length = match status {
        100 => 0,
        _ => field("content-length")
            .unwrap_or_else(|| panic!("an answer without its length: {head}"))
            .parse()
            .unwrap(),
    };
    let close = field("connection") == Some("close");
    if sent.len() < end + length {
        return None;
    }
    let body = sent[end..end + length].to_vec();
    sent.drain(..end + length);
    Some(Answer {
        status,
        close,
        body,
    })
}

/// Every answer until the server closes the connection.
fn closed(stream: &mut TcpStream) -> Vec<Answer> {
    let mut sent = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => sent.extend_from_slice(&chunk[..read]),
            // Closed on bytes it left unread.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(error) => panic!("the connection stays open: {error}"),
        }
    }
    let answers = std::iter::from_fn(|| next(&mut sent)).collect();
    assert!(sent.is_empty(), "part of an answer: {sent:?}");
    answers
}

/// The next answer on a connection that stays open.
fn answered(stream: &mut TcpStream) -> Answer {
    let mut sent = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if let Some(answer) = next(&mut sent) {
            return answer;
        }
        stream.read_exact(&mut byte).unwrap();
        sent.push(byte[0]);
    }
}

fn statuses(answers: &[Answer]) -> Vec<u16> {
    answers.iter().map(|answer| answer.status).collect()
}

/// A request's head for `path`, with `fields` beside its host.
fn head(method: &str, path: &str, fields: &[&str]) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: node\r\n");
    for field in fields {
        head += field;
        head += "\r\n";
    }
    head += "\r\n";
    head.into_bytes()
}

#[test]
fn a_head_past_the_limit_is_431_whole_or_not() {
    let server = Server::start();
    // Whole, just past the limit; then never ended, well past it.
    let long = format!("X: {}", "a".repeat(MAX_HEAD));
    let whole = server.exchange(&head("GET", "/", &[&long]));
    assert_eq!(statuses(&whole), [431]);
    let mut partial = head("GET", "/", &[&long]);
    partial.truncate(partial.len() - 4);
    partial.extend_from_slice(&[b'a'; 8192]);
    assert_eq!(statuses(&server.exchange(&partial)), [431]);
    assert_eq!(server.handled(), 0);
}

#[test]
fn more_header_lines_than_32_is_431() {
    let server = Server::start();
    let fields: Vec<String> = (0..40).map(|at| format!("X{at}: 1")).collect();
    let fields: Vec<&str> = fields.iter().map(String::as_str).collect();
    // The host's line is the 32nd.
    let most = [&fields[..30], &["Connection: close"]].concat();
    assert_eq!(statuses(&server.exchange(&head("GET", "/", &most))), [200]);
    assert_eq!(
        statuses(&server.exchange(&head("GET", "/", &fields))),
        [431]
    );
    assert_eq!(server.handled(), 1);
}

/// Requests on one connection are answered in order, those sent before an
/// answer came included, each with its path as it was sent.
#[test]
fn a_connection_is_kept_between_requests() {
    let server = Server::start();
    let mut stream = server.connect();
    let first = head("POST", "/a%2Fb?c=%20&d", &["Content-Length: 3"]);
    stream
        .write_all(&[first, b"abc".to_vec(), head("GET", "/second", &[])].concat())
        .unwrap();
    let answer = answered(&mut stream);
    assert_eq!(answer.text(), "POST /a%2Fb?c=%20&d 3");
    assert!(!answer.close);
    assert_eq!(answered(&mut stream).text(), "GET /second 0");
    stream
        .write_all(&head("GET", "/last", &["Connection: close"]))
        .unwrap();
    let last = closed(&mut stream);
    assert_eq!(last[0].text(), "GET /last 0");
    assert!(last[0].close && last.len() == 1);
}

/// A client that sends its request and shuts its side is answered.
#[test]
fn a_client_that_shut_its_side_is_answered() {
    let server = Server::start();
    let mut stream = server.connect();
    stream
        .write_all(&[&head("POST", "/slow", &["Content-Length: 2"])[..], b"ab"].concat())
        .unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let answers = closed(&mut stream);
    assert_eq!(statuses(&answers), [200]);
    assert_eq!(answers[0].text(), "POST /slow 2");
}

/// A `HEAD` is told its answer's length, none included, and sent no body.
#[test]
fn a_head_request_is_told_the_length_alone() {
    let server = Server::start();
    for (path, length) in [("/", 8), ("/none", 0)] {
        let mut stream = server.connect();
        let request = head("HEAD", path, &["Connection: close"]);
        stream.write_all(&request).unwrap();
        let mut sent = String::new();
        stream.read_to_string(&mut sent).unwrap();
        let sent = sent.to_ascii_lowercase();
        let said = format!("content-length: {length}\r\n");
        assert!(sent.contains(&said) && sent.ends_with("\r\n\r\n"), "{sent}");
    }
}

/// Before a request, and in the middle of one's body.
#[test]
fn an_idle_connection_is_closed() {
    let server = Server::hurried();
    let body = [&head("POST", "/", &["Content-Length: 9"])[..], b"ab"].concat();
    for sent in [&b""[..], &body] {
        let start = Instant::now();
        assert_eq!(server.exchange(sent), []);
        let lasted = start.elapsed();
        assert!(lasted >= IDLE, "ended early: {lasted:?}");
        assert!(lasted < IDLE + LATE, "still open: {lasted:?}");
    }
    assert_eq!(server.handled(), 0);
}

/// A request sent a byte at a time is never idle, and ends at its
/// deadline: in its head or in its body, a connection's first or not.
#[test]
fn a_trickled_request_ends_at_its_deadline() {
    let server = Server::hurried();
    let body = head("POST", "/", &["Content-Length: 1000"]);
    std::thread::scope(|scope| {
        for (first, whole, trickled) in [
            (true, &b""[..], b'G'),
            (true, &body, b'x'),
            (false, &body, b'x'),
        ] {
            let mut stream = server.connect();
            scope.spawn(move || {
                if !first {
                    stream.write_all(&head("GET", "/", &[])).unwrap();
                    assert_eq!(answered(&mut stream).status, 200);
                }
                let start = Instant::now();
                stream.write_all(whole).unwrap();
                // Until the connection is gone, which a write or two finds.
                while start.elapsed() < DEADLINE + LATE && stream.write_all(&[trickled]).is_ok() {
                    std::thread::sleep(IDLE / 20);
                }
                let lasted = start.elapsed();
                assert!(lasted >= DEADLINE, "ended early: {lasted:?}");
                assert!(lasted < DEADLINE + LATE, "still open: {lasted:?}");
            });
        }
    });
    assert_eq!(server.handled(), 1);
}

/// A deadline is one request's to arrive, or one answer's to leave: a
/// handler takes what it takes, and the requests and answers after it have
/// times of their own.
#[test]
fn a_deadline_is_each_requests_and_each_answers_own() {
    let server = Server::hurried();
    let mut stream = server.connect();
    for path in ["/", "/slow", "/"] {
        stream.write_all(&head("GET", path, &[])).unwrap();
        assert_eq!(answered(&mut stream).text(), format!("GET {path} 0"));
    }
    let last = head("GET", "/large", &["Connection: close"]);
    stream.write_all(&last).unwrap();
    assert_eq!(closed(&mut stream)[0].body.len(), LARGE);
}

/// An answer its client does not take, or takes slowly, ends at its
/// deadline.
#[test]
fn an_answer_not_taken_ends_at_its_deadline() {
    let server = Server::hurried();
    for slowly in [false, true] {
        let mut stream = server.connect();
        let start = Instant::now();
        stream.write_all(&head("GET", "/large", &[])).unwrap();
        let mut taken = [0u8; 4096];
        stream.read_exact(&mut taken[..1]).unwrap();
        while server.open() > 0 {
            assert!(start.elapsed() < DEADLINE + LATE, "still open");
            if slowly {
                stream.read_exact(&mut taken).unwrap();
            }
            std::thread::sleep(IDLE / 40);
        }
        assert!(start.elapsed() >= DEADLINE, "ended early");
    }
}

#[test]
fn a_chunked_body_is_411() {
    let server = Server::start();
    let mut request = head("POST", "/", &["Transfer-Encoding: chunked"]);
    request.extend_from_slice(b"2\r\nab\r\n0\r\n\r\n");
    let answers = server.exchange(&request);
    assert_eq!(statuses(&answers), [411]);
    assert!(answers[0].close);
    assert_eq!(server.handled(), 0);
}

#[test]
fn what_is_not_http_is_400() {
    let server = Server::start();
    for request in [
        &b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nno colon\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: ten\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\nab",
        b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
    ] {
        let answers = server.exchange(request);
        assert_eq!(statuses(&answers), [400], "{request:?}");
        assert!(answers[0].close);
    }
    assert_eq!(server.handled(), 0);
}

/// A client that asks before it sends a body is told to go on once the
/// body is wanted, and is refused in its place when it is not.
#[test]
fn a_body_is_asked_for_only_when_it_is_wanted() {
    let server = Server::refusing(Arc::new(|request| {
        (request.path == "/refused").then(|| Response::new(401, b"no".to_vec()))
    }));
    let expects = |path: &str, length: usize| {
        let length = format!("Content-Length: {length}");
        head("POST", path, &["Expect: 100-continue", &length])
    };
    let mut wanted = server.connect();
    wanted.write_all(&expects("/", 2)).unwrap();
    assert_eq!(answered(&mut wanted).status, 100);
    wanted.write_all(b"ab").unwrap();
    assert_eq!(answered(&mut wanted).text(), "POST / 2");

    let refused = server.exchange(&expects("/refused", 2));
    assert_eq!(statuses(&refused), [401]);
    assert!(refused[0].close && refused[0].body == b"no");
    let too_large = server.exchange(&expects("/", BODY + 1));
    assert_eq!(statuses(&too_large), [413]);
    assert!(too_large[0].close);
    assert_eq!(server.handled(), 1);
}

/// A refusal from the head reads a small body and keeps the connection;
/// one of a large body leaves it unread, and closes.
#[test]
fn a_refusal_from_the_head_reads_no_large_body() {
    let server = Server::refusing(Arc::new(|request| {
        (request.path != "/").then(|| Response::new(429, Vec::new()))
    }));
    let mut small = server.connect();
    small
        .write_all(&head("POST", "/small", &["Content-Length: 2"]))
        .unwrap();
    small.write_all(b"ab").unwrap();
    let refusal = answered(&mut small);
    assert_eq!((refusal.status, refusal.close), (429, false));
    small.write_all(&head("GET", "/", &[])).unwrap();
    assert_eq!(answered(&mut small).text(), "GET / 0");

    let length = format!("Content-Length: {INSTALL}");
    let large = server.exchange(&head("POST", "/a/install", &[&length]));
    assert_eq!(statuses(&large), [429]);
    assert!(large[0].close);
    assert_eq!(server.handled(), 1);
}

/// Past the large bodies held at once, one is refused from its head; a
/// small one is not.
#[test]
fn a_large_body_past_those_held_is_503() {
    let server = Server::start();
    let length = format!("Content-Length: {}", BODY + 1);
    let mut held = server.connect();
    let asks = head("POST", "/a/install", &[&length, "Expect: 100-continue"]);
    held.write_all(&asks).unwrap();
    assert_eq!(answered(&mut held).status, 100, "it holds the one place");
    let refused = server.exchange(&head("POST", "/a/install", &[&length]));
    assert_eq!(statuses(&refused), [503]);
    assert!(refused[0].close);
    let mut small = server.connect();
    small
        .write_all(
            &[
                &head("POST", "/a/install", &["Content-Length: 2"])[..],
                b"ab",
            ]
            .concat(),
        )
        .unwrap();
    assert_eq!(answered(&mut small).text(), "POST /a/install 2");
    held.write_all(&[b'x'; BODY + 1]).unwrap();
    assert_eq!(
        answered(&mut held).text(),
        format!("POST /a/install {}", BODY + 1)
    );
}
