use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tcp::Session;

const PADDED_WRITES: u8 = 16;

pub(super) fn wrap(session: Session) -> Session {
    let bound = session.bound_addr();
    Session::from_stream(
        Padding {
            inner: session,
            received: 0,
            sent: 0,
            unread: BytesMut::new(),
            data: Bytes::new(),
            pending: Bytes::new(),
        },
        bound,
    )
}

struct Padding {
    inner: Session,
    received: u8,
    sent: u8,
    unread: BytesMut,
    data: Bytes,
    pending: Bytes,
}

impl Padding {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            let length = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending))?;
            if length == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.pending.advance(length);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_padded(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.unread.len() >= 4 {
                let mut header = &self.unread[..4];
                let data = usize::from(header.get_u16());
                let padding = usize::from(header.get_u16());
                if self.unread.len() >= 4 + data + padding {
                    let frame = self.unread.split_to(4 + data + padding).freeze();
                    self.data = frame.slice(4..4 + data);
                    self.received += 1;
                    return Poll::Ready(Ok(()));
                }
            }
            let mut buffer = [0; 4096];
            let mut buffer = ReadBuf::new(&mut buffer);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                if !self.unread.is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                self.received = PADDED_WRITES;
                return Poll::Ready(Ok(()));
            }
            self.unread.extend_from_slice(buffer.filled());
        }
    }
}

impl AsyncRead for Padding {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.data.is_empty() {
            if self.received >= PADDED_WRITES {
                if self.unread.is_empty() {
                    return Pin::new(&mut self.inner).poll_read(cx, out);
                }
                let length = self.unread.len().min(out.remaining());
                out.put_slice(&self.unread.split_to(length));
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_padded(cx))?;
        }
        let length = self.data.len().min(out.remaining());
        out.put_slice(&self.data.split_to(length));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Padding {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain(cx))?;
        if self.sent >= PADDED_WRITES || data.is_empty() {
            return Pin::new(&mut self.inner).poll_write(cx, data);
        }
        let length = data.len().min(usize::from(u16::MAX));
        let pad = fastrand::u16(256..768);
        let mut bytes = Vec::with_capacity(4 + length + usize::from(pad));
        bytes.extend_from_slice(&(length as u16).to_be_bytes());
        bytes.extend_from_slice(&pad.to_be_bytes());
        bytes.extend_from_slice(&data[..length]);
        bytes.resize(4 + length + usize::from(pad), 0);
        self.pending = bytes.into();
        self.sent += 1;
        if let Poll::Ready(result) = self.poll_drain(cx) {
            result?;
        }
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
