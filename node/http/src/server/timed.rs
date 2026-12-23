//! A connection's stream with its waits bounded, so that no client holds
//! one by sending or by taking bytes slowly.

use std::io::{Error, ErrorKind, IoSlice, Result};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use hyper::rt::{Read, ReadBufCursor, Write};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

use super::Limits;

/// A stream that fails a read or a write past its time: idle too long, a
/// request not whole by its deadline, or an answer not taken by its own.
pub(super) struct Timed<'a, S> {
    stream: S,
    limits: &'a Limits,
    /// Set once a request has arrived whole.
    arrived: &'a AtomicBool,
    /// By when the request under way must have arrived, from its first
    /// byte on: the first read since the one before it arrived. Bytes that
    /// came with that one do not count, so theirs is an idle wait more.
    arriving: Option<Instant>,
    /// By when what is being written must have left, from its first byte
    /// until all of it has.
    leaving: Option<Instant>,
    reading: Wait,
    writing: Wait,
}

impl<'a, S> Timed<'a, S> {
    /// `stream` under `limits`. Whoever takes its requests sets `arrived`
    /// as each has arrived whole.
    pub(super) fn new(stream: S, limits: &'a Limits, arrived: &'a AtomicBool) -> Self {
        Self {
            stream,
            limits,
            arrived,
            arriving: None,
            leaving: None,
            reading: Wait::default(),
            writing: Wait::default(),
        }
    }

    /// A step in writing, polled as `poll` does, within an answer's time.
    fn write<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<Result<T>>,
    ) -> Poll<Result<T>>
    where
        S: Unpin,
    {
        let until = *self
            .leaving
            .get_or_insert_with(|| Instant::now() + self.limits.answer);
        let polled = poll(Pin::new(&mut self.stream), cx);
        self.writing.bound(polled, cx, until)
    }
}

/// A wait on the client under way, if there is one.
#[derive(Default)]
struct Wait(Option<Pin<Box<Sleep>>>);

impl Wait {
    /// `polled`, or a failure if it has waited until its time: `until`, as
    /// given when the wait began.
    fn bound<T>(
        &mut self,
        polled: Poll<Result<T>>,
        cx: &mut Context<'_>,
        until: Instant,
    ) -> Poll<Result<T>> {
        if polled.is_ready() {
            self.0 = None;
            return polled;
        }
        let sleep = self.0.get_or_insert_with(|| Box::pin(sleep_until(until)));
        ready!(sleep.as_mut().poll(cx));
        Poll::Ready(Err(Error::new(
            ErrorKind::TimedOut,
            "an idle or slow connection",
        )))
    }
}

impl<S: AsyncRead + Unpin> Read for Timed<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut into: ReadBufCursor<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();
        if this.arrived.swap(false, Ordering::Relaxed) {
            this.arriving = None;
        }
        let now = Instant::now();
        let mut chunk = [0u8; 8192];
        let most = chunk.len().min(into.remaining());
        let mut read = ReadBuf::new(&mut chunk[..most]);
        let polled = Pin::new(&mut this.stream).poll_read(cx, &mut read);
        if !read.filled().is_empty() {
            this.arriving.get_or_insert(now + this.limits.request);
            into.put_slice(read.filled());
        }
        let idle = now + this.limits.idle;
        let until = this.arriving.map_or(idle, |deadline| deadline.min(idle));
        this.reading.bound(polled, cx, until)
    }
}

impl<S: AsyncWrite + Unpin> Write for Timed<'_, S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<Result<usize>> {
        self.get_mut()
            .write(cx, |stream, cx| stream.poll_write(cx, bytes))
    }

    /// A head and its body leave together, neither copied into a buffer
    /// that outlives them.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        parts: &[IoSlice<'_>],
    ) -> Poll<Result<usize>> {
        self.get_mut()
            .write(cx, |stream, cx| stream.poll_write_vectored(cx, parts))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    /// Whoever writes flushes once it has nothing more to write.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();
        ready!(this.write(cx, |stream, cx| stream.poll_flush(cx)))?;
        this.leaving = None;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        self.get_mut()
            .write(cx, |stream, cx| stream.poll_shutdown(cx))
    }
}
