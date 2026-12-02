//! V2Ray byte-stream transports independent of the protocol carried inside them.

mod carrier;
mod http2;
pub mod quic;

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use carrier::Transport;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A carrier stream with storage for bytes consumed while identifying its framing.
pub struct StreamIo {
    inner: Box<dyn Io>,
    read_ahead: Bytes,
    _lease: Option<Box<dyn Send>>,
}

impl StreamIo {
    /// Wraps an established bidirectional byte stream.
    pub fn new(inner: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        Self {
            inner: Box::new(inner),
            read_ahead: Bytes::new(),
            _lease: None,
        }
    }

    fn hold(mut self, lease: impl Send + 'static) -> Self {
        self._lease = Some(Box::new(lease));
        self
    }

    fn prepend_read_ahead(&mut self, bytes: Bytes) {
        if self.read_ahead.is_empty() {
            self.read_ahead = bytes;
        } else {
            let mut prefix = BytesMut::with_capacity(bytes.len() + self.read_ahead.len());
            prefix.extend_from_slice(&bytes);
            prefix.extend_from_slice(&self.read_ahead);
            self.read_ahead = prefix.freeze();
        }
    }
}

impl AsyncRead for StreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_ahead.is_empty() {
            return Pin::new(&mut *self.inner).poll_read(cx, out);
        }
        let count = out.remaining().min(self.read_ahead.len());
        out.put_slice(&self.read_ahead[..count]);
        self.read_ahead.advance(count);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}
