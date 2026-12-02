use std::{
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tcp::Session;

/// Joins the request to the first payload write. Reads can start the request
/// too, so a target that speaks first can still send its greeting.
pub(super) struct PendingRequest {
    inner: Session,
    header: Bytes,
    flushed: bool,
}

impl PendingRequest {
    pub fn new(inner: Session, header: Bytes) -> Self {
        Self {
            inner,
            header,
            flushed: false,
        }
    }

    fn poll_header(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        while !self.header.is_empty() {
            let size = self.header.len();
            let slices = [IoSlice::new(&self.header), IoSlice::new(data)];
            let count = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, &slices))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.header.advance(count.min(size));
            if count > size {
                return Poll::Ready(Ok(count - size));
            }
        }
        Poll::Ready(Ok(0))
    }
}

impl AsyncRead for PendingRequest {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.flushed {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PendingRequest {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let sent = ready!(self.poll_header(cx, data))?;
        if sent != 0 {
            return Poll::Ready(Ok(sent));
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_header(cx, &[]))?;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_header(cx, &[]))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
