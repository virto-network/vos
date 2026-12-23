//! One SSH connection to a gateway and its `vos-api` channel: the host key
//! pinned, the client authenticated by an ed25519 key drawn for this
//! connection alone, the node API's frames multiplexed over the channel.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use russh::client;
use russh::keys::{PublicKeyOrCertificate, ssh_key};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use vos_api::client::{Answer, Multiplexed};
use vos_api::{Kind, Mark};
use zeroize::Zeroize;

use super::dial::Stream;

/// The gateway's `vos-api` subsystem.
pub const SUBSYSTEM: &str = "vos-api";
/// The SSH user: the gateway admits any key as no one in particular.
const USER: &str = "vos";

/// Accepts only a pinned host key.
pub(crate) struct Pinned {
    host_keys: Vec<[u8; 32]>,
}

impl client::Handler for Pinned {
    type Error = russh::Error;

    /// A bare key only: a certificate is not the key pinned.
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(matches!(key, PublicKeyOrCertificate::PublicKey { key, .. }
            if key.key_data().ed25519().is_some_and(|key| self.host_keys.contains(&key.0))))
    }
}

/// `stream`, each write flushed before it counts as written. A Tor stream
/// holds what is written until it is flushed, and russh writes its version
/// line without flushing it, then waits for the gateway's: unflushed, the
/// line never leaves, and the gateway drops the connection at its handshake
/// deadline.
///
/// A write whose flush is pending holds the count of the bytes the stream
/// took across polls, so it must be polled again with the same bytes until
/// it is ready, never dropped for another write: the bytes left already,
/// and another write's would be counted as theirs.
///
/// Once `closed` it fails whatever is asked of it: russh ends a session when
/// its handle is dropped, but not before a key exchange or a write under way
/// is done, which a gateway can stall for good.
struct Flushed<S = Stream> {
    stream: S,
    /// The bytes of a write taken but not yet flushed.
    unflushed: Option<usize>,
    closed: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<S> Flushed<S> {
    fn new(stream: S, closed: CancellationToken) -> Self {
        Self {
            stream,
            unflushed: None,
            closed: Box::pin(closed.cancelled_owned()),
        }
    }

    /// Fails once the connection is closed, `cx` woken when it is.
    fn open(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        match self.closed.as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::ErrorKind::ConnectionAborted.into()),
            Poll::Pending => Ok(()),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Flushed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.open(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Flushed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.open(cx)?;
        let written = match self.unflushed {
            Some(written) => written,
            None => {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
                self.unflushed = Some(written);
                written
            }
        };
        let flushed = ready!(Pin::new(&mut self.stream).poll_flush(cx));
        // Done with this write, flushed or failed: the next write is its own.
        self.unflushed = None;
        flushed?;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.open(cx)?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.open(cx)?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Why a connection did not open.
#[derive(Debug)]
pub(crate) enum OpenError {
    Ssh(russh::Error),
    /// The gateway refused the key or the subsystem.
    Refused,
    /// The operating system had no randomness to give.
    Randomness,
}

/// An open connection, closed once dropped.
pub(crate) struct Connection {
    api: Multiplexed,
    /// When its last request was made or answered.
    last: Mutex<Instant>,
    /// Cancelled once it is closed, by the client or by its stream's end:
    /// nothing more is written or read, and every request in flight ends.
    closed: CancellationToken,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close();
    }
}

impl Connection {
    /// SSH over `stream`, the gateway's host key one of `host_keys`, under
    /// a key drawn now, and its `vos-api` channel; closed with `closed`,
    /// its own, which an opening that fails or is dropped cancels.
    pub async fn open(
        stream: Stream,
        host_keys: Vec<[u8; 32]>,
        closed: CancellationToken,
    ) -> Result<Self, OpenError> {
        let config = Arc::new(client::Config {
            // The client's deadlines end a connection, not russh's timers.
            inactivity_timeout: None,
            ..client::Config::default()
        });
        let opening = closed.clone().drop_guard();
        let stream = Flushed::new(stream, closed.clone());
        let mut handle = client::connect_stream(config, stream, Pinned { host_keys })
            .await
            .map_err(OpenError::Ssh)?;
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| OpenError::Randomness)?;
        let key = ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&seed));
        seed.zeroize();
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None);
        if !handle
            .authenticate_publickey(USER, key)
            .await
            .map_err(OpenError::Ssh)?
            .success()
        {
            return Err(OpenError::Refused);
        }
        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(OpenError::Ssh)?;
        channel
            .request_subsystem(true, SUBSYSTEM)
            .await
            .map_err(OpenError::Ssh)?;
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Success) => break,
                Some(russh::ChannelMsg::WindowAdjusted { .. }) => continue,
                _ => return Err(OpenError::Refused),
            }
        }
        let (reader, writer) = tokio::io::split(channel.into_stream());
        let (api, carrying) = vos_api::client::multiplexed(reader.compat(), writer.compat_write());
        let ended = closed.clone();
        tokio::spawn(async move {
            ended.run_until_cancelled(carrying).await;
            ended.cancel();
            drop(handle);
        });
        opening.disarm();
        Ok(Self {
            api,
            last: Mutex::new(Instant::now()),
            closed,
        })
    }

    /// Send a request of `kind` holding `body`: its answer, or none once
    /// `deadline` passes, the stream ends or the client closes the
    /// connection.
    pub async fn request(&self, kind: Kind, body: &[u8], deadline: Duration) -> Option<Answer> {
        self.touch();
        let request = self.api.request(kind as u16, Mark::Unmarked, body);
        let request = self.closed.run_until_cancelled(request);
        let answer = tokio::time::timeout(deadline, request).await;
        self.touch();
        answer.ok()??.ok()
    }

    /// Count it as used now: false if it is closed.
    pub fn touch(&self) -> bool {
        let mut last = self.last.lock().expect("the last request's time");
        *last = Instant::now();
        !self.is_closed()
    }

    pub fn close(&self) {
        self.closed.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    /// The token cancelled once it is closed.
    pub fn closed(&self) -> CancellationToken {
        self.closed.clone()
    }

    /// Close it once it has gone `idle` without a request.
    pub fn close_idle(self: &Arc<Self>, idle: Duration) {
        let (closed, connection) = (self.closed(), Arc::downgrade(self));
        tokio::spawn(async move {
            while let Some(connection) = connection.upgrade() {
                let left = {
                    // Closed under the lock, so a request that counts it as
                    // used knows whether it was in time.
                    let last = connection.last.lock().expect("the last request's time");
                    let left = idle.saturating_sub(last.elapsed());
                    if left.is_zero() {
                        return connection.close();
                    }
                    left
                };
                drop(connection);
                let slept = closed.run_until_cancelled(tokio::time::sleep(left));
                if slept.await.is_none() {
                    return;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    /// A writer whose first `pending` flushes are pending, holding what it
    /// took, and failing its next flush when told.
    #[derive(Default)]
    struct Slow {
        taken: Vec<u8>,
        pending: usize,
        fail: bool,
    }

    impl AsyncWrite for Slow {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.taken.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.pending > 0 {
                self.pending -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if std::mem::take(&mut self.fail) {
                return Poll::Ready(Err(io::Error::other("the stream broke")));
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn write(flushed: &mut Flushed<Slow>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(flushed).poll_write(&mut cx, bytes)
    }

    /// A write whose first flush is pending is counted once, when its flush
    /// is done, and its bytes are taken once.
    #[test]
    fn a_pending_flush_counts_its_write_once() {
        let slow = Slow {
            pending: 1,
            ..Slow::default()
        };
        let mut flushed = Flushed::new(slow, CancellationToken::new());
        assert!(write(&mut flushed, b"SSH-2.0-vos\r\n").is_pending());
        let Poll::Ready(Ok(written)) = write(&mut flushed, b"SSH-2.0-vos\r\n") else {
            panic!("the flush is done");
        };
        assert_eq!(written, 13);
        assert_eq!(flushed.stream.taken, b"SSH-2.0-vos\r\n");
        assert_eq!(flushed.unflushed, None);
    }

    /// A flush that fails ends its write: the next write is taken anew.
    #[test]
    fn a_failed_flush_ends_its_write() {
        let slow = Slow {
            fail: true,
            ..Slow::default()
        };
        let mut flushed = Flushed::new(slow, CancellationToken::new());
        assert!(matches!(write(&mut flushed, b"one"), Poll::Ready(Err(_))));
        assert_eq!(flushed.unflushed, None);
        let Poll::Ready(Ok(written)) = write(&mut flushed, b"other") else {
            panic!("the next write is taken");
        };
        assert_eq!(written, 5);
        assert_eq!(flushed.stream.taken, b"oneother");
    }

    /// A gateway that stalls holds no session once its connection is
    /// closed: the write waiting on it is woken, and fails.
    #[tokio::test]
    async fn a_closed_connection_ends_a_stalled_write() {
        let closed = CancellationToken::new();
        // Nothing reads the other end, whose buffer is full.
        let (stream, _gateway) = tokio::io::duplex(1);
        let mut flushed = Flushed::new(stream, closed.clone());
        flushed.write_all(b"S").await.unwrap();
        let stalled = tokio::spawn(async move { flushed.write_all(b"SH").await });
        tokio::task::yield_now().await;
        assert!(!stalled.is_finished());
        closed.cancel();
        let ended = tokio::time::timeout(Duration::from_secs(5), stalled).await;
        ended.expect("at once").unwrap().unwrap_err();
    }
}
