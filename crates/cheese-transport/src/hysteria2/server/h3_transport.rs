use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use h3::{
    error::Code,
    quic::{
        Connection, ConnectionErrorIncoming, OpenStreams, RecvStream, SendStream,
        SendStreamUnframed, StreamErrorIncoming, StreamId, WriteBuf,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
    time::timeout,
};

use crate::hysteria2::{HANDSHAKE_TIMEOUT, wire};

type Inspect = Pin<Box<dyn Future<Output = Option<(Stream, bool)>> + Send>>;
const MAX_PENDING: usize = 64;

/// Dispatches a connection's streams from one accept queue. It preserves the
/// inspected prefix for both the H3 request decoder and the Hysteria decoder.
pub(super) struct Transport {
    inner: Streams<h3_quinn::Connection>,
    pending: FuturesUnordered<Inspect>,
    proxy: mpsc::Sender<Stream>,
}

impl Transport {
    pub fn new(connection: quinn::Connection, proxy: mpsc::Sender<Stream>) -> Self {
        Self {
            inner: Streams(h3_quinn::Connection::new(connection)),
            pending: FuturesUnordered::new(),
            proxy,
        }
    }
}

pub(super) struct Streams<S>(S);

impl<
    S: OpenStreams<
            Bytes,
            SendStream = h3_quinn::SendStream<Bytes>,
            BidiStream = h3_quinn::BidiStream<Bytes>,
        >,
> OpenStreams<Bytes> for Streams<S>
{
    type BidiStream = Stream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Stream, StreamErrorIncoming>> {
        self.0.poll_open_bidi(cx).map_ok(Stream::new)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.0.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.0.close(code, reason);
    }
}

impl OpenStreams<Bytes> for Transport {
    type BidiStream = Stream;
    type SendStream = h3_quinn::SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Stream, StreamErrorIncoming>> {
        self.inner.poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.inner.close(code, reason);
    }
}

impl Connection<Bytes> for Transport {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Streams<h3_quinn::OpenStreams>;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        Connection::<Bytes>::poll_accept_recv(&mut self.inner.0, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Stream, ConnectionErrorIncoming>> {
        for _ in 0..MAX_PENDING {
            while self.pending.len() < MAX_PENDING {
                let Poll::Ready(stream) =
                    Connection::<Bytes>::poll_accept_bidi(&mut self.inner.0, cx)
                else {
                    break;
                };
                self.pending.push(Box::pin(inspect(stream?)));
            }
            match self.pending.poll_next_unpin(cx) {
                Poll::Ready(Some(Some((stream, true)))) => {
                    if let Err(error) = self.proxy.try_send(stream) {
                        let mut stream = error.into_inner();
                        stream.reset(0);
                        stream.stop_sending(0);
                    }
                }
                Poll::Ready(Some(Some((stream, false)))) => return Poll::Ready(Ok(stream)),
                Poll::Ready(Some(None)) => {}
                Poll::Ready(None) | Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn opener(&self) -> Self::OpenStreams {
        Streams(Connection::<Bytes>::opener(&self.inner.0))
    }
}

async fn inspect(mut inner: h3_quinn::BidiStream<Bytes>) -> Option<(Stream, bool)> {
    let mut prefix = BytesMut::new();
    timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let bytes = poll_fn(|cx| inner.poll_data(cx)).await.ok()??;
            prefix.extend_from_slice(&bytes);
            if let Some(frame) = wire::get_varint(&mut prefix.as_ref()) {
                return Some((
                    Stream {
                        inner,
                        prefix: prefix.freeze(),
                    },
                    frame == wire::TCP_REQUEST as usize,
                ));
            }
        }
    })
    .await
    .ok()
    .flatten()
}

pub(super) struct Stream {
    inner: h3_quinn::BidiStream<Bytes>,
    prefix: Bytes,
}

impl Stream {
    fn new(inner: h3_quinn::BidiStream<Bytes>) -> Self {
        Self {
            inner,
            prefix: Bytes::new(),
        }
    }
}

impl RecvStream for Stream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if self.prefix.is_empty() {
            self.inner.poll_data(cx)
        } else {
            Poll::Ready(Ok(Some(std::mem::take(&mut self.prefix))))
        }
    }

    fn stop_sending(&mut self, error: u64) {
        self.inner.stop_sending(error);
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl SendStream<Bytes> for Stream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, bytes: T) -> Result<(), StreamErrorIncoming> {
        self.inner.send_data(bytes)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, error: u64) {
        self.inner.reset(error);
    }

    fn send_id(&self) -> StreamId {
        self.inner.send_id()
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(mut data) = ready!(self.poll_data(cx)).map_err(io::Error::other)? {
            let len = buf.remaining().min(data.len());
            buf.put_slice(&data[..len]);
            data.advance(len);
            self.prefix = data;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner
            .poll_send(cx, &mut bytes)
            .map_err(io::Error::other)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_finish(cx).map_err(io::Error::other)
    }
}
