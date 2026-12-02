use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::Mutex,
    time::timeout,
};

use crate::{
    address::{encode_address, read_address},
    inbound::Handler,
    stream::{DialOptions, Open, StreamDialer},
    tcp::{self, ConnectRequest, Destination, Session},
    udp::{DatagramDialer, DatagramPath},
    uot,
};

use super::{brutal, invalid, mux_session};

const DOMAIN: &str = "sp.mux.sing-box.arpa";
const PORT: u16 = 444;
/// Wire protocols offered by sing-box multiplexing.
#[derive(Clone, Copy, Debug, Default)]
#[repr(u8)]
pub enum Protocol {
    /// Simple stream multiplexing.
    Smux = 0,
    /// Yet another stream multiplexer.
    Yamux = 1,
    /// HTTP/2 streams.
    #[default]
    H2mux = 2,
}

impl Protocol {
    fn from_wire(value: u8) -> io::Result<Self> {
        match value {
            0 => Ok(Self::Smux),
            1 => Ok(Self::Yamux),
            2 => Ok(Self::H2mux),
            _ => Err(invalid("unknown Trojan multiplex protocol")),
        }
    }
}

/// Connection and stream limits for sing-box HTTP/2 multiplexing.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Multiplex protocol used by the outbound.
    pub protocol: Protocol,
    /// Optional limit on pooled connections.
    pub max_connections: Option<usize>,
    /// Number of streams to prefer on each connection before opening another.
    pub min_streams: Option<usize>,
    /// Number of streams to allow per connection when the pool is unbounded.
    pub max_streams: Option<usize>,
    /// Add padding to the initial records on each multiplex connection.
    pub padding: bool,
    /// Optional TCP Brutal bandwidth negotiation on the native TCP socket.
    pub brutal: Option<brutal::Bandwidth>,
}

/// A Trojan outbound using pooled multiplex connections for TCP and UDP.
pub struct Client {
    trojan: super::Client,
    options: Options,
    connections: Mutex<Vec<mux_session::Client>>,
}

impl Client {
    /// Wraps an authenticated Trojan outbound with multiplexing.
    pub fn new(trojan: super::Client, options: Options) -> Self {
        Self {
            trojan,
            options,
            connections: Mutex::default(),
        }
    }

    async fn open(
        &self,
        target: &Destination,
        flags: u16,
        opts: DialOptions,
    ) -> io::Result<Session> {
        let mut request = flags.to_be_bytes().to_vec();
        encode_address(&mut request, target)?;
        let (mut stream, driver) = self.open_stream_inner(opts).await?;
        stream.write_all(&request).await?;
        let local = stream.bound_addr();
        Ok(Session::from_stream(
            Reply {
                stream,
                ready: false,
                _driver: driver,
            },
            local,
        ))
    }

    async fn open_stream_inner(
        &self,
        opts: DialOptions,
    ) -> io::Result<(Session, Option<std::sync::Arc<mux_session::Driver>>)> {
        let mut pool = self.connections.lock().await;
        pool.retain(|connection| !connection.is_closed());
        if let Some(connection) = pool.iter().min_by_key(|connection| connection.active()) {
            let active = connection.active();
            let reuse = self.options.brutal.is_some()
                || match self.options.max_connections {
                    Some(limit) => {
                        pool.len() >= limit || active < self.options.min_streams.unwrap_or(1)
                    }
                    None => {
                        active
                            < self
                                .options
                                .max_streams
                                .or(self.options.min_streams)
                                .unwrap_or(8)
                    }
                };
            if (active == 0 || reuse)
                && let Ok(stream) = connection.open().await
            {
                return Ok(stream);
            }
        }
        let target = Destination::Domain(DOMAIN.into(), PORT);
        let mut carrier = self
            .trojan
            .connect(&target, opts, self.options.brutal.is_some())
            .await?;
        let control = carrier.tcp_control.clone();
        if self.options.padding {
            let count = fastrand::u16(256..768);
            let mut header = vec![1, self.options.protocol as u8, 1];
            header.extend_from_slice(&count.to_be_bytes());
            header.resize(5 + usize::from(count), 0);
            carrier.write_all(&header).await?;
            carrier = super::mux_padding::wrap(carrier);
        } else {
            carrier.write_all(&[0, self.options.protocol as u8]).await?;
        }
        let connection = mux_session::Client::new(carrier, self.options.protocol).await?;
        if let Some(bandwidth) = self.options.brutal {
            let (mut stream, _driver) = connection.open().await?;
            brutal::negotiate(&mut stream, bandwidth, control.as_ref()).await?;
        }
        let stream = connection.open().await?;
        pool.push(connection);
        Ok(stream)
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move { timeout(opts.handshake_timeout, self.open(target, 0, opts)).await? })
    }
}

impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            let stream = timeout(opts.handshake_timeout, self.open(target, 3, opts)).await??;
            let relay = uot::Relay::from_stream(stream, None, true);
            Ok(DatagramPath::Proxy(Box::new(relay), target.clone()))
        })
    }
}

pub(super) fn is_target(target: &Destination) -> bool {
    matches!(target, Destination::Domain(domain, PORT) if domain.eq_ignore_ascii_case(DOMAIN))
}

pub(super) async fn serve(
    mut stream: Session,
    peer: SocketAddr,
    user: Option<String>,
    handler: impl Handler + Clone + 'static,
    options: Options,
) -> io::Result<()> {
    let control = stream.tcp_control.clone();
    let version = stream.read_u8().await?;
    let protocol = Protocol::from_wire(stream.read_u8().await?)?;
    if version > 1 {
        return Err(invalid("unsupported Trojan multiplex protocol"));
    }
    let is_padded = version == 1 && stream.read_u8().await? != 0;
    if is_padded {
        let len = usize::from(stream.read_u16().await?);
        stream.read_exact(&mut vec![0; len]).await?;
        stream = super::mux_padding::wrap(stream);
    } else if options.padding {
        return Err(invalid("Trojan multiplex requires padding"));
    }
    mux_session::serve(protocol, stream, move |stream| {
        let user = user.clone();
        let handler = handler.clone();
        let control = control.clone();
        async move {
            serve_stream(
                stream,
                peer,
                user,
                &handler,
                options.brutal,
                control.as_ref(),
            )
            .await
        }
    })
    .await
}

async fn serve_stream(
    mut stream: Session,
    peer: SocketAddr,
    user: Option<String>,
    handler: &impl Handler,
    bandwidth: Option<brutal::Bandwidth>,
    control: Option<&tcp::SocketControl>,
) -> io::Result<()> {
    let (flags, destination) = timeout(super::HANDSHAKE_TIMEOUT, async {
        let flags = stream.read_u16().await?;
        let atyp = stream.read_u8().await?;
        Ok::<_, io::Error>((flags, read_address(&mut stream, atyp).await?))
    })
    .await??;
    if flags & 1 != 0 {
        stream.write_u8(0).await?;
        let target = (flags & 2 == 0).then_some(destination);
        let relay = uot::Relay::from_stream(stream, target, true);
        return handler
            .relay_udp(uot::Inbound::from_relay(relay, peer, user))
            .await;
    }
    if brutal::is_exchange(&destination) {
        return timeout(
            super::HANDSHAKE_TIMEOUT,
            brutal::respond(stream, bandwidth, control),
        )
        .await?;
    }
    match handler
        .connect_tcp(
            peer,
            ConnectRequest {
                destination,
                auth_user: user,
            },
        )
        .await
    {
        Ok(mut remote) => {
            stream.write_u8(0).await?;
            tcp::relay(&mut stream, &mut remote).await
        }
        Err(error) => {
            stream.write_all(&[1, 0]).await?;
            Err(io::Error::other(format!(
                "multiplex TCP request failed: {error:?}"
            )))
        }
    }
}

struct Reply {
    stream: Session,
    ready: bool,
    _driver: Option<std::sync::Arc<mux_session::Driver>>,
}

impl AsyncRead for Reply {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if data.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.ready {
            let mut status = [0];
            let mut buffer = ReadBuf::new(&mut status);
            ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            if status[0] != 0 {
                return Poll::Ready(Err(io::Error::other("remote multiplex request failed")));
            }
            self.ready = true;
        }
        Pin::new(&mut self.stream).poll_read(cx, data)
    }
}

impl AsyncWrite for Reply {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
