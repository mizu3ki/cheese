use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use hyper::http::{HeaderMap, Method, Request, Response, StatusCode, header};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::{AbortHandle, JoinSet},
};

use crate::tcp::Session;

use super::Transport;

pub(super) async fn connect(
    transport: &Transport,
    session: Session,
    mut request: Request<()>,
    first: Bytes,
) -> io::Result<(Session, Bytes)> {
    let grpc = matches!(transport, Transport::Grpc { .. });
    if grpc {
        request
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/grpc".parse().unwrap());
        request
            .headers_mut()
            .insert(header::TE, "trailers".parse().unwrap());
    }
    let bound = session.bound_addr();
    let (mut sender, mut connection) = h2::client::handshake(session)
        .await
        .map_err(io::Error::other)?;
    let ping = connection.ping_pong();
    let (idle, timeout) = transport.http2_timeouts();
    let driver = Arc::new(Driver(
        tokio::spawn(run_connection(connection, ping, idle, timeout)).abort_handle(),
    ));
    let (reply, mut send) = sender
        .send_request(request, false)
        .map_err(io::Error::other)?;
    let first = if grpc { encode(&first) } else { first };
    send.reserve_capacity(first.len());
    let mut first = first;
    while !first.is_empty() {
        let capacity = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .transpose()
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        if capacity > 0 {
            let data = first.split_to(first.len().min(capacity));
            send.send_data(data, false).map_err(io::Error::other)?;
        }
    }
    let stream = Pipe::new(Receive::Pending(reply), send, grpc, false, Some(driver));
    Ok((Session::from_stream(stream, bound), Bytes::new()))
}

struct Driver(AbortHandle);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn run_connection(
    connection: h2::client::Connection<Session>,
    ping: Option<h2::PingPong>,
    idle: Option<Duration>,
    timeout: Option<Duration>,
) {
    if let (Some(mut ping), Some(idle)) = (ping, idle) {
        let keep_alive = async {
            loop {
                tokio::time::sleep(idle).await;
                tokio::time::timeout(
                    timeout.unwrap_or(Duration::from_secs(15)),
                    ping.ping(h2::Ping::opaque()),
                )
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?;
            }
            #[allow(unreachable_code)]
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            _ = connection => {},
            _ = keep_alive => {},
        }
    } else {
        let _ = connection.await;
    }
}

pub(super) struct MuxClient {
    sender: h2::client::SendRequest<Bytes>,
    driver: Arc<Driver>,
    bound: std::net::SocketAddr,
}

impl MuxClient {
    pub(super) async fn new(session: Session) -> io::Result<Self> {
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

    pub(super) async fn open(&self) -> io::Result<Session> {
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
        let stream = Pipe::new(
            Receive::Pending(reply),
            send,
            false,
            false,
            Some(self.driver.clone()),
        );
        Ok(Session::from_stream(stream, self.bound))
    }
}

pub(super) async fn serve<F>(
    transport: Option<&Transport>,
    session: Session,
    mut handle: impl FnMut(Session) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let bound = session.bound_addr();
    let control = session.tcp_control.clone();
    let grpc = matches!(transport, Some(Transport::Grpc { .. }));
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(128);
    let mut connection = builder.handshake(session).await.map_err(io::Error::other)?;
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            next = connection.accept() => {
                let Some(result) = next else { return Ok(()) };
                let (request, mut response) = result.map_err(io::Error::other)?;
                let mut reply = Response::new(());
                if transport.is_some_and(|transport| !transport.accepts_http2(&request)) {
                    *reply.status_mut() = StatusCode::NOT_FOUND;
                    response.send_response(reply, true).map_err(io::Error::other)?;
                    continue;
                }
                match transport {
                    Some(Transport::Grpc { .. }) => {
                        reply.headers_mut().insert(header::CONTENT_TYPE, "application/grpc".parse().unwrap());
                    }
                    Some(Transport::Http { headers, .. }) => *reply.headers_mut() = headers.clone(),
                    _ => {},
                }
                let send = response.send_response(reply, false).map_err(io::Error::other)?;
                let stream = Pipe::new(Receive::Body(request.into_body()), send, grpc, true, None);
                let mut session = Session::from_stream(stream, bound);
                session.tcp_control = control.clone();
                tasks.spawn(handle(session));
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%error, "Trojan HTTP/2 stream ended");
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
                    "Trojan HTTP/2 transport returned {}",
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
    grpc: bool,
    trailers: bool,
    ended: bool,
    buffer: BytesMut,
    data: Bytes,
    _driver: Option<Arc<Driver>>,
}

impl Pipe {
    fn new(
        recv: Receive,
        send: SendStream<Bytes>,
        grpc: bool,
        reply: bool,
        driver: Option<Arc<Driver>>,
    ) -> Self {
        Self {
            recv,
            send,
            grpc,
            trailers: grpc && reply,
            ended: false,
            buffer: BytesMut::new(),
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
            if self.grpc
                && let Some(data) = decode(&mut self.buffer)?
            {
                self.data = data;
                continue;
            }
            let bytes = match ready!(self.recv.poll_data(cx))? {
                Some(data) => data,
                None if !self.buffer.is_empty() => {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                None => return Poll::Ready(Ok(())),
            };
            if self.grpc {
                self.buffer.extend_from_slice(&bytes);
            } else {
                self.data = bytes;
            }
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
        const GRPC_OVERHEAD: usize = 9;
        let overhead = if self.grpc { GRPC_OVERHEAD } else { 0 };
        let count = data.len().min(16 * 1024);
        self.send.reserve_capacity(count + overhead);
        let capacity = loop {
            let capacity = ready!(self.send.poll_capacity(cx))
                .transpose()
                .map_err(io::Error::other)?
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
            if capacity > overhead {
                break capacity;
            }
        };
        let count = count.min(capacity - overhead);
        let bytes = if self.grpc {
            encode(&data[..count])
        } else {
            Bytes::copy_from_slice(&data[..count])
        };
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
            if self.trailers {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                self.send
                    .send_trailers(trailers)
                    .map_err(io::Error::other)?;
            } else {
                self.send
                    .send_data(Bytes::new(), true)
                    .map_err(io::Error::other)?;
            }
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}

fn encode(data: &[u8]) -> Bytes {
    let mut size = data.len();
    let mut protobuf = vec![0x0a];
    while size >= 0x80 {
        protobuf.push(size as u8 | 0x80);
        size >>= 7;
    }
    protobuf.push(size as u8);
    let mut output = BytesMut::with_capacity(5 + protobuf.len() + data.len());
    output.put_u8(0);
    output.put_u32((protobuf.len() + data.len()) as u32);
    output.extend_from_slice(&protobuf);
    output.extend_from_slice(data);
    output.freeze()
}

fn decode(input: &mut BytesMut) -> io::Result<Option<Bytes>> {
    if input.len() < 5 {
        return Ok(None);
    }
    let mut header = &input[..5];
    let compression = header.get_u8();
    let length = header.get_u32() as usize;
    if compression != 0 || !(2..=4 * 1024 * 1024).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported gRPC message",
        ));
    }
    if input.len() < length + 5 {
        return Ok(None);
    }
    let mut body = input.split_to(5 + length).freeze();
    body.advance(5);
    if body.get_u8() != 0x0a {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing gRPC data field",
        ));
    }
    let mut size = 0;
    for shift in (0..28).step_by(7) {
        if body.is_empty() {
            break;
        }
        let byte = body.get_u8();
        size |= usize::from(byte & 0x7f) << shift;
        if byte < 0x80 && size == body.len() {
            return Ok(Some(body));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid gRPC data length",
    ))
}

pub(super) fn request(
    method: Method,
    host: &str,
    path: &str,
    tls: bool,
    headers: &HeaderMap,
) -> io::Result<Request<()>> {
    let scheme = if tls { "https" } else { "http" };
    let mut request = Request::builder()
        .method(method)
        .uri(format!("{scheme}://{host}{path}"))
        .body(())
        .map_err(io::Error::other)?;
    *request.headers_mut() = headers.clone();
    request.headers_mut().remove(header::HOST);
    Ok(request)
}
