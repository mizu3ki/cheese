use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::{AbortHandle, JoinSet},
};

use crate::StreamIo;

struct Driver(AbortHandle);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct MuxClient {
    sender: h2::client::SendRequest<Bytes>,
    driver: Arc<Driver>,
    bound: std::net::SocketAddr,
}

impl MuxClient {
    pub(super) async fn new(session: StreamIo) -> io::Result<Self> {
        let bound = session.bound_addr();
        let (sender, connection) = h2::client::handshake(session)
            .await
            .map_err(io::Error::other)?;
        let driver = Arc::new(Driver(tokio::spawn(connection).abort_handle()));
        Ok(Self {
            sender,
            driver,
            bound,
        })
    }

    pub(super) fn active(&self) -> usize {
        Arc::strong_count(&self.driver) - 1
    }

    pub(super) fn is_closed(&self) -> bool {
        self.driver.0.is_finished()
    }

    pub(super) async fn open(&self) -> io::Result<StreamIo> {
        let mut sender = self
            .sender
            .clone()
            .ready()
            .await
            .map_err(io::Error::other)?;
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("localhost:443")
            .body(())
            .map_err(io::Error::other)?;
        let (reply, send) = sender
            .send_request(request, false)
            .map_err(io::Error::other)?;
        let stream = Pipe::new(Receive::Pending(reply), send, Some(self.driver.clone()));
        Ok(StreamIo::new(stream, self.bound))
    }
}

pub(super) async fn serve<F>(
    session: StreamIo,
    mut handle: impl FnMut(StreamIo) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let bound = session.bound_addr();
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(128);
    let mut connection = builder.handshake(session).await.map_err(io::Error::other)?;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            next = connection.accept() => {
                let Some(result) = next else { return Ok(()) };
                let (request, mut response) = result.map_err(io::Error::other)?;
                let send = response.send_response(Response::new(()), false).map_err(io::Error::other)?;
                let stream = Pipe::new(Receive::Body(request.into_body()), send, None);
                tasks.spawn(handle(StreamIo::new(stream, bound)));
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%error, "H2MUX stream ended");
                }
            }
        }
    }
}

enum Receive {
    Pending(h2::client::ResponseFuture),
    Body(RecvStream),
}

impl Receive {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        if let Self::Pending(response) = self {
            let reply = ready!(Pin::new(response).poll(cx)).map_err(io::Error::other)?;
            if reply.status() != StatusCode::OK {
                return Poll::Ready(Err(io::Error::other(format!(
                    "H2MUX transport returned {}",
                    reply.status()
                ))));
            }
            *self = Self::Body(reply.into_body());
        }
        let Self::Body(recv) = self else {
            unreachable!()
        };
        let data = ready!(recv.poll_data(cx))
            .transpose()
            .map_err(io::Error::other)?;
        if let Some(data) = &data {
            recv.flow_control()
                .release_capacity(data.len())
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(data))
    }
}

struct Pipe {
    recv: Receive,
    send: SendStream<Bytes>,
    ended: bool,
    data: Bytes,
    _driver: Option<Arc<Driver>>,
}

impl Pipe {
    fn new(recv: Receive, send: SendStream<Bytes>, driver: Option<Arc<Driver>>) -> Self {
        Self {
            recv,
            send,
            ended: false,
            data: Bytes::new(),
            _driver: driver,
        }
    }
}

impl AsyncRead for Pipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.data.is_empty() {
            let Some(data) = ready!(self.recv.poll_data(cx))? else {
                return Poll::Ready(Ok(()));
            };
            self.data = data;
        }
        let count = self.data.len().min(out.remaining());
        out.put_slice(&self.data.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Pipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let count = data.len().min(16 * 1024);
        self.send.reserve_capacity(count);
        let capacity = loop {
            let capacity = ready!(self.send.poll_capacity(cx))
                .transpose()
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            if capacity > 0 {
                break capacity;
            }
        };
        let count = count.min(capacity);
        let bytes = Bytes::copy_from_slice(&data[..count]);
        self.send
            .send_data(bytes, false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ended {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}
