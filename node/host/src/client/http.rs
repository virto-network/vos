//! HTTP/1.1 to one node, over kept connections, plain or in TLS.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{ClientError, Target};
use crate::lock;
use vos_http::MAX_HEAD;

/// A connection is used again only if it was idle less than this long,
/// well within the node's idle limit.
const REUSE: Duration = Duration::from_secs(20);
const CONNECT: Duration = Duration::from_secs(10);
/// A request's answer may take this long: an install prepares a program.
pub(super) const ANSWER: Duration = Duration::from_secs(300);
/// The largest answer taken: a schema, a reply, a refusal.
const MAX_ANSWER: usize = 16 << 20;
/// The largest request body sent in one write with its head.
const ONE_WRITE: usize = 64 << 10;

trait Stream: Read + Write + Send {}

impl<T: Read + Write + Send> Stream for T {}

struct Connection {
    stream: Box<dyn Stream>,
    /// What was read of the answer under way: none is left over on a
    /// connection kept.
    buffer: Vec<u8>,
    used: Instant,
}

/// Idle connections kept open to one node.
const IDLE_CONNECTIONS: usize = 4;

/// HTTP/1.1 to one node, keeping connections open between requests.
/// Requests may go at once, each on a connection of its own.
pub(super) struct Http {
    pub(super) target: Target,
    idle: Mutex<Vec<Connection>>,
    /// How long a request's answer may take.
    answer: Duration,
}

impl Http {
    /// One whose requests are answered within `answer`, connecting within
    /// it too.
    pub(super) fn within(target: &Target, answer: Duration) -> Self {
        Self {
            target: target.clone(),
            idle: Mutex::new(Vec::new()),
            answer,
        }
    }

    /// An idle connection still fresh enough, or a new one, and whether
    /// it was kept.
    fn connection(&self) -> std::io::Result<(Connection, bool)> {
        let fresh = {
            let mut idle = lock(&self.idle);
            idle.retain(|connection| connection.used.elapsed() < REUSE);
            idle.pop()
        };
        match fresh {
            Some(connection) => Ok((connection, true)),
            None => Ok((self.connect()?, false)),
        }
    }

    fn keep(&self, mut connection: Connection) {
        connection.used = Instant::now();
        let mut idle = lock(&self.idle);
        if idle.len() < IDLE_CONNECTIONS {
            idle.push(connection);
        }
    }

    fn connect(&self) -> std::io::Result<Connection> {
        let addresses: Vec<SocketAddr> = match &self.target.loopback {
            Some(addresses) => addresses.clone(),
            None => self.target.authority.to_socket_addrs()?.collect(),
        };
        let mut last = None;
        let mut tcp = None;
        let connect = CONNECT.min(self.answer);
        for address in addresses {
            match TcpStream::connect_timeout(&address, connect) {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(error) => last = Some(error),
            }
        }
        let tcp = tcp.ok_or_else(|| {
            last.unwrap_or_else(|| std::io::Error::other("the host has no address"))
        })?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(connect))?;
        tcp.set_write_timeout(Some(connect))?;
        let stream: Box<dyn Stream> = match &self.target.tls {
            Some((config, name)) => {
                let tls = rustls::ClientConnection::new(Arc::clone(config), name.clone())
                    .map_err(std::io::Error::other)?;
                let mut stream = rustls::StreamOwned::new(tls, tcp);
                // Handshake now, within the connect timeout, so a wrong key
                // or a stalled node fails here, not mid-request.
                while stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock)?;
                }
                stream.sock.set_read_timeout(Some(self.answer))?;
                stream.sock.set_write_timeout(Some(self.answer))?;
                Box::new(stream)
            }
            None => {
                tcp.set_read_timeout(Some(self.answer))?;
                tcp.set_write_timeout(Some(self.answer))?;
                Box::new(tcp)
            }
        };
        Ok(Connection {
            stream,
            buffer: Vec::new(),
            used: Instant::now(),
        })
    }

    /// Send a request, with an `Authorization` header's value if any, and
    /// read its answer. `repeatable` says the node
    /// takes it twice as once (a read, or a signed call or query, which
    /// the node deduplicates): such a request that fails on a kept
    /// connection before any answer arrives is sent once more on a new
    /// one. The node likely restarted, so no kept connection is used.
    pub(super) fn request(
        &self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
        repeatable: bool,
    ) -> Result<(u16, Vec<u8>), ClientError> {
        let failed = |error: std::io::Error| ClientError::Http(error.to_string());
        let authorization =
            authorization.map_or(String::new(), |value| format!("Authorization: {value}\r\n"));
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n{authorization}\r\n",
            self.target.authority,
            body.len(),
        );
        let (mut connection, kept) = self.connection().map_err(failed)?;
        let (status, body, close) = match exchange(&mut connection, head.as_bytes(), body) {
            Ok(answer) => answer,
            Err((_, false)) if kept && repeatable => {
                lock(&self.idle).clear();
                connection = self.connect().map_err(failed)?;
                exchange(&mut connection, head.as_bytes(), body)
                    .map_err(|(error, _)| failed(error))?
            }
            Err((error, _)) => return Err(failed(error)),
        };
        if !close {
            self.keep(connection);
        }
        Ok((status, body))
    }
}

/// Write a request and read its answer: the status, the body, and whether
/// the node closes the connection after it. On failure, whether any of
/// the answer had arrived.
fn exchange(
    connection: &mut Connection,
    head: &[u8],
    body: &[u8],
) -> Result<(u16, Vec<u8>, bool), (std::io::Error, bool)> {
    // A small request in one write, so it wakes the node once; a large one
    // (an install) is not copied for it.
    let written = if body.len() <= ONE_WRITE {
        let mut request = Vec::with_capacity(head.len() + body.len());
        request.extend_from_slice(head);
        request.extend_from_slice(body);
        connection.stream.write_all(&request)
    } else {
        connection
            .stream
            .write_all(head)
            .and_then(|()| connection.stream.write_all(body))
    };
    written
        .and_then(|()| connection.stream.flush())
        .map_err(|error| (error, false))?;
    read_answer(connection).map_err(|error| {
        let answered = !connection.buffer.is_empty();
        (error, answered)
    })
}

/// The next answer on `connection`: its status, its body, and whether the
/// connection ends with it, as the node closes it or sent more than the
/// answer.
fn read_answer(connection: &mut Connection) -> std::io::Result<(u16, Vec<u8>, bool)> {
    let invalid = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, why.to_string());
    let mut chunk = [0u8; 8192];
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut answer = httparse::Response::new(&mut headers);
        match answer.parse(&connection.buffer) {
            Ok(httparse::Status::Complete(head)) => {
                let status = answer.code.unwrap_or(0);
                let length =
                    length(answer.headers).ok_or_else(|| invalid("an answer without a length"))?;
                if length > MAX_ANSWER {
                    return Err(invalid("an answer larger than any the node gives"));
                }
                let close = named(answer.headers, "connection")
                    .any(|value| value.eq_ignore_ascii_case(b"close"));
                while connection.buffer.len() < head + length {
                    let read = connection.stream.read(&mut chunk)?;
                    if read == 0 {
                        return Err(invalid("the answer ended early"));
                    }
                    connection.buffer.extend_from_slice(&chunk[..read]);
                }
                let body = connection.buffer[head..head + length].to_vec();
                connection.buffer.drain(..head + length);
                return Ok((status, body, close || !connection.buffer.is_empty()));
            }
            Ok(httparse::Status::Partial) => {
                if connection.buffer.len() > MAX_HEAD {
                    return Err(invalid("an answer's head too large"));
                }
                let read = connection.stream.read(&mut chunk)?;
                if read == 0 {
                    return Err(invalid("the connection closed"));
                }
                connection.buffer.extend_from_slice(&chunk[..read]);
            }
            Err(_) => return Err(invalid("an answer that is not HTTP")),
        }
    }
}

/// The values of the headers called `name`.
fn named<'a>(headers: &'a [httparse::Header], name: &'a str) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

/// A body's length as its head says it: in digits alone, and the same each
/// time it is said.
fn length(headers: &[httparse::Header]) -> Option<usize> {
    let mut said = named(headers, "content-length");
    let first = said.next()?;
    if !first.iter().all(u8::is_ascii_digit) || said.any(|again| again != first) {
        return None;
    }
    std::str::from_utf8(first).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node that has sent `0`, and takes what it is sent.
    struct Sent(std::io::Cursor<Vec<u8>>);

    impl Read for Sent {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(into)
        }
    }

    impl Write for Sent {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn answer(sent: &str) -> std::io::Result<(u16, Vec<u8>, bool)> {
        read_answer(&mut Connection {
            stream: Box::new(Sent(std::io::Cursor::new(sent.into()))),
            buffer: Vec::new(),
            used: Instant::now(),
        })
    }

    #[test]
    fn a_connection_with_more_than_the_answer_is_not_kept() {
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n";
        let body = || b"ab".to_vec();
        assert_eq!(
            answer(&format!("{head}\r\nab")).unwrap(),
            (200, body(), false)
        );
        assert_eq!(
            answer(&format!("{head}\r\nabHTTP")).unwrap(),
            (200, body(), true)
        );
        assert_eq!(
            answer(&format!("{head}Connection: close\r\n\r\nab")).unwrap(),
            (200, body(), true)
        );
    }

    #[test]
    fn an_answers_length_is_said_once_in_digits() {
        let said = |lengths: &[&str]| {
            let lines: String = lengths
                .iter()
                .map(|length| format!("Content-Length: {length}\r\n"))
                .collect();
            answer(&format!("HTTP/1.1 200 OK\r\n{lines}\r\nab")).ok()
        };
        assert!(said(&["2"]).is_some() && said(&["2", "2"]).is_some());
        for refused in [&[][..], &[""], &["+2"], &["-2"], &["2, 2"], &["2", "1"]] {
            assert_eq!(said(refused), None, "{refused:?}");
        }
    }
}
