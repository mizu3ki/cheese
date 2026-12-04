use std::{convert::Infallible, future::Future, io, net::SocketAddr, num::NonZeroUsize, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, header, server, service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{Connection, Endpoint, crypto::rustls::QuicServerConfig};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::timeout,
};

use super::{IDLE_TIMEOUT, MAX_MESSAGE, MEDIA_TYPE, Protocol, invalid, read_frame, write_frame};

const MAX_TASKS: usize = 128;

/// The DNS service's decision for an incoming request.
pub enum Reply {
    /// A DNS response in wire format.
    Message(Vec<u8>),
    /// The request was deliberately discarded.
    Drop,
}

/// One or more DNS sockets owned by a single inbound configuration.
pub struct Listener {
    address: SocketAddr,
    sockets: Vec<Socket>,
    path: Arc<str>,
}

enum Socket {
    Udp(UdpSocket),
    Tcp(TcpListener, Protocol, Option<cheese_tls::Server>),
    Quic(Endpoint, Protocol, std::time::Duration),
}

impl Listener {
    /// Binds DNS listeners using one configured address. When both plain TCP
    /// and UDP use port zero, both sockets bind the same assigned port.
    pub async fn bind(
        address: SocketAddr,
        protocols: &[Protocol],
        tls: Option<cheese_tls::ServerConfig>,
        path: String,
    ) -> io::Result<Self> {
        Self::bind_with_options(address, protocols, tls, path, &Default::default(), None)
    }

    /// Binds every DNS protocol with the shared listener socket settings.
    pub fn bind_with_options(
        mut address: SocketAddr,
        protocols: &[Protocol],
        tls: Option<cheese_tls::ServerConfig>,
        path: String,
        options: &crate::socket::Options,
        handshake_timeout: Option<std::time::Duration>,
    ) -> io::Result<Self> {
        let (mut tcp, mut udp) = match protocols {
            [first, second] if address.port() == 0 && first.datagram() != second.datagram() => {
                let (tcp, udp) = options.listen_tcp_udp_ephemeral(address)?;
                (Some(tcp), Some(udp))
            }
            _ => (None, None),
        };
        let mut listen_tcp = |address| tcp.take().map_or_else(|| options.listen_tcp(address), Ok);
        let mut bind_udp = |address| udp.take().map_or_else(|| options.bind_std_udp(address), Ok);
        let mut sockets = Vec::new();
        for &protocol in protocols {
            let socket = match protocol {
                Protocol::Udp => Socket::Udp(UdpSocket::from_std(bind_udp(address)?)?),
                Protocol::Tcp => Socket::Tcp(listen_tcp(address)?, protocol, None),
                Protocol::Tls | Protocol::Https => {
                    let config = configure_tls(tls.clone(), protocol)?;
                    Socket::Tcp(
                        listen_tcp(address)?,
                        protocol,
                        Some(
                            cheese_tls::Server::new(config)
                                .with_handshake_timeout(handshake_timeout),
                        ),
                    )
                }
                Protocol::H3 | Protocol::Quic => {
                    let crypto = QuicServerConfig::try_from(configure_tls(tls.clone(), protocol)?)
                        .map_err(invalid)?;
                    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
                    Socket::Quic(
                        Endpoint::new(
                            Default::default(),
                            Some(config),
                            bind_udp(address)?,
                            Arc::new(quinn::TokioRuntime),
                        )?,
                        protocol,
                        handshake_timeout.unwrap_or(IDLE_TIMEOUT),
                    )
                }
            };
            address = socket.local_addr()?;
            sockets.push(socket);
        }
        if sockets.is_empty() {
            return Err(invalid("DNS inbound requires a protocol"));
        }
        Ok(Self {
            address,
            sockets,
            path: path.into(),
        })
    }

    /// Returns the actual address of the bound sockets.
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Serves until shutdown resolves, then closes sockets and their queries.
    pub async fn serve<F>(
        self,
        handler: impl Fn(SocketAddr, Protocol, Vec<u8>) -> F + Send + Sync + 'static,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()>
    where
        F: Future<Output = Reply> + Send + 'static,
    {
        let handler = Arc::new(handler);
        let mut sockets = JoinSet::new();
        let (stop, signal) = watch::channel(());
        for socket in self.sockets {
            sockets.spawn(socket.run(handler.clone(), self.path.clone(), signal.clone()));
        }
        let result = tokio::select! {
            () = shutdown => Ok(()),
            result = sockets.join_next() => result.map_or(Ok(()), |result| result.map_err(io::Error::other)?),
        };
        drop(stop);
        while sockets.join_next().await.is_some() {}
        result
    }
}

fn configure_tls(
    config: Option<cheese_tls::ServerConfig>,
    protocol: Protocol,
) -> io::Result<cheese_tls::ServerConfig> {
    let mut tls = config.ok_or_else(|| invalid("encrypted DNS inbound requires TLS"))?;
    tls.alpn_protocols = match protocol {
        Protocol::Tls => vec![b"dot".to_vec()],
        Protocol::Https => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Protocol::H3 => vec![b"h3".to_vec()],
        Protocol::Quic => vec![b"doq".to_vec()],
        _ => unreachable!(),
    };
    Ok(tls)
}

impl Socket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Udp(socket) => socket.local_addr(),
            Self::Tcp(listener, ..) => listener.local_addr(),
            Self::Quic(endpoint, ..) => endpoint.local_addr(),
        }
    }

    async fn run<F>(
        self,
        handler: Arc<impl Fn(SocketAddr, Protocol, Vec<u8>) -> F + Send + Sync + 'static>,
        path: Arc<str>,
        mut shutdown: watch::Receiver<()>,
    ) -> io::Result<()>
    where
        F: Future<Output = Reply> + Send + 'static,
    {
        match self {
            Self::Udp(socket) => {
                let mut tasks = JoinSet::new();
                let socket = Arc::new(socket);
                let mut buffer = vec![0; MAX_MESSAGE];
                let result = loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => break Ok(()),
                        Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                        received = socket.recv_from(&mut buffer), if tasks.len() < MAX_TASKS => {
                            let (size, peer) = match received {
                                Ok(packet) => packet,
                                Err(error) => break Err(error),
                            };
                            let packet = buffer[..size].to_vec();
                            let socket = socket.clone();
                            let handler = handler.clone();
                            tasks.spawn(async move {
                                if let Reply::Message(answer) = handler(peer, Protocol::Udp, packet).await {
                                    let _ = socket.send_to(&answer, peer).await;
                                }
                            });
                        }
                    }
                };
                tasks.shutdown().await;
                result
            }
            Self::Tcp(listener, protocol, tls) => {
                let tls = Arc::new(tls);
                crate::tcp::serve_until(
                    listener,
                    NonZeroUsize::new(MAX_TASKS),
                    move |stream, peer| {
                        let (handler, tls, path) = (handler.clone(), tls.clone(), path.clone());
                        async move {
                            let call = move |packet| handler(peer, protocol, packet);
                            serve_tcp(stream, protocol, tls.as_ref().as_ref(), path, call).await
                        }
                    },
                    async {
                        let _ = shutdown.changed().await;
                    },
                )
                .await
            }
            Self::Quic(endpoint, protocol, handshake_timeout) => {
                crate::quic::serve_until(
                    endpoint,
                    protocol.name(),
                    Some(MAX_TASKS),
                    handshake_timeout,
                    move |connection, peer| {
                        let (handler, path) = (handler.clone(), path.clone());
                        async move {
                            let call = Arc::new(move |packet| handler(peer, protocol, packet));
                            if protocol == Protocol::H3 {
                                serve_h3(connection, path, call).await
                            } else {
                                serve_doq(connection, call).await
                            }
                        }
                    },
                    async {
                        let _ = shutdown.changed().await;
                    },
                )
                .await;
                Ok(())
            }
        }
    }
}

async fn serve_tcp<F: Future<Output = Reply> + Send + 'static>(
    stream: TcpStream,
    protocol: Protocol,
    tls: Option<&cheese_tls::Server>,
    path: Arc<str>,
    call: impl Fn(Vec<u8>) -> F + Send + Sync + 'static,
) -> io::Result<()> {
    let session = crate::tcp::Session::from_tcp_stream(stream)?;
    let (stream, alpn) = match tls {
        Some(tls) => {
            timeout(
                tls.handshake_timeout().unwrap_or(IDLE_TIMEOUT),
                crate::stream::accept_tls(session, tls),
            )
            .await??
        }
        None => (session, None),
    };
    if protocol != Protocol::Https {
        return serve_frames(stream, call).await;
    }
    let handler = Arc::new(call);
    let service = service_fn(move |request: Request<Incoming>| {
        let handler = handler.clone();
        let path = path.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = Limited::new(body, MAX_MESSAGE).collect().await;
            let response = match body {
                Ok(body) => {
                    http_reply(
                        Request::from_parts(parts, body.to_bytes().to_vec()),
                        &path,
                        handler.as_ref(),
                    )
                    .await
                }
                Err(_) => response(StatusCode::PAYLOAD_TOO_LARGE, Vec::new()),
            };
            Ok::<_, Infallible>(response.map(|body| Full::new(Bytes::from(body))))
        }
    });
    let stream = TokioIo::new(stream);
    if alpn.as_deref() == Some(b"h2") {
        server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(stream, service)
            .await
            .map_err(io::Error::other)
    } else {
        server::conn::http1::Builder::new()
            .serve_connection(stream, service)
            .await
            .map_err(io::Error::other)
    }
}

/// Serves successive framed queries over an already accepted byte stream.
pub async fn serve_frames<F: Future<Output = Reply>>(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    call: impl Fn(Vec<u8>) -> F,
) -> io::Result<()> {
    loop {
        let query = match timeout(IDLE_TIMEOUT, read_frame(&mut stream)).await? {
            Ok(query) => query,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        if let Reply::Message(answer) = call(query).await {
            timeout(IDLE_TIMEOUT, write_frame(&mut stream, &answer)).await??;
        }
    }
}

async fn serve_doq<F: Future<Output = Reply> + Send + 'static>(
    connection: Connection,
    call: Arc<impl Fn(Vec<u8>) -> F + Send + Sync + 'static>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            stream = connection.accept_bi(), if tasks.len() < MAX_TASKS => {
                let (mut send, mut recv) = stream.map_err(io::Error::other)?;
                let call = call.clone();
                tasks.spawn(async move {
                    let query = timeout(IDLE_TIMEOUT, async {
                        let packet = read_frame(&mut recv).await?;
                        if packet[..2] != [0, 0] || recv.read(&mut [0]).await.map_err(io::Error::other)?.is_some() {
                            return Err(invalid("invalid DoQ query"));
                        }
                        Ok(packet)
                    }).await;
                    match query {
                        Ok(Ok(packet)) => match call(packet).await {
                            Reply::Message(mut answer) => {
                                answer[..2].fill(0);
                                if timeout(IDLE_TIMEOUT, write_frame(&mut send, &answer)).await.is_ok_and(|result| result.is_ok()) {
                                    let _ = send.finish();
                                }
                            }
                            Reply::Drop => { let _ = send.reset(3u32.into()); }
                        },
                        _ => { let _ = send.reset(2u32.into()); }
                    }
                });
            }
        }
    }
}

async fn serve_h3<F: Future<Output = Reply> + Send + 'static>(
    connection: Connection,
    path: Arc<str>,
    call: Arc<impl Fn(Vec<u8>) -> F + Send + Sync + 'static>,
) -> io::Result<()> {
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            resolver = h3.accept(), if requests.len() < MAX_TASKS => {
                let Some(resolver) = resolver.map_err(io::Error::other)? else { return Ok(()) };
                let (path, call) = (path.clone(), call.clone());
                requests.spawn(async move {
                    if let Err(error) = timeout(IDLE_TIMEOUT, async move {
                        let (request, mut stream) = resolver.resolve_request().await.map_err(io::Error::other)?;
                        let mut body = Vec::new();
                        while let Some(mut chunk) = stream.recv_data().await.map_err(io::Error::other)? {
                            if body.len() + chunk.remaining() > MAX_MESSAGE {
                                return Err(invalid("oversized DoH request"));
                            }
                            let len = chunk.remaining();
                            body.extend_from_slice(&chunk.copy_to_bytes(len));
                        }
                        let reply = http_reply(request.map(|()| body), &path, call.as_ref()).await;
                        let (parts, body) = reply.into_parts();
                        stream.send_response(Response::from_parts(parts, ())).await.map_err(io::Error::other)?;
                        if !body.is_empty() { stream.send_data(Bytes::from(body)).await.map_err(io::Error::other)?; }
                        stream.finish().await.map_err(io::Error::other)
                    }).await.map_err(io::Error::from).and_then(|result| result) {
                        tracing::debug!(%error, "DoH3 request ended");
                    }
                });
            }
        }
    }
}

async fn http_reply<F: Future<Output = Reply>>(
    request: Request<Vec<u8>>,
    path: &str,
    call: &impl Fn(Vec<u8>) -> F,
) -> Response<Vec<u8>> {
    if request.uri().path() != path {
        return response(StatusCode::NOT_FOUND, Vec::new());
    }
    let body = match *request.method() {
        Method::GET => request
            .uri()
            .query()
            .and_then(|query| {
                query
                    .split('&')
                    .find_map(|param| param.strip_prefix("dns="))
            })
            .and_then(|query| URL_SAFE_NO_PAD.decode(query).ok()),
        Method::POST
            if request
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                == Some(MEDIA_TYPE) =>
        {
            Some(request.into_body())
        }
        Method::POST => return response(StatusCode::UNSUPPORTED_MEDIA_TYPE, Vec::new()),
        _ => return response(StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
    };
    let Some(body) = body.filter(|body| (12..=MAX_MESSAGE).contains(&body.len())) else {
        return response(StatusCode::BAD_REQUEST, Vec::new());
    };
    match call(body).await {
        Reply::Message(answer) => response(StatusCode::OK, answer),
        Reply::Drop => response(StatusCode::GATEWAY_TIMEOUT, Vec::new()),
    }
}

fn response(status: StatusCode, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut response = Response::builder().status(status);
    if status == StatusCode::OK {
        response = response
            .header(header::CONTENT_TYPE, MEDIA_TYPE)
            .header(header::CACHE_CONTROL, "no-store");
    }
    response.body(body).expect("valid DoH response headers")
}
