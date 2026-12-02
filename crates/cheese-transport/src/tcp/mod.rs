use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

mod listener;
pub use listener::serve_until;

/// A host and port, represented either as a socket address or as an unresolved name.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Destination {
    /// An IPv4 or IPv6 socket address with its port.
    Ip(SocketAddr),
    /// A domain name and port. A dialer may resolve the name locally or pass it upstream.
    Domain(String, u16),
}

/// Target and verified identity passed from an inbound protocol to its router.
pub struct ConnectRequest {
    /// Requested tunnel target.
    pub destination: Destination,
    /// Verified username, when supplied by the inbound protocol.
    pub auth_user: Option<String>,
}

/// Failure returned to an inbound protocol when it asks to connect to a target.
#[derive(Debug)]
pub enum ConnectError {
    /// Routing policy rejected this connection.
    Rejected,
    /// The runtime could not select or use an outbound for the request.
    Unavailable,
    /// A socket dial or an upstream proxy handshake failed.
    Dial(io::Error),
}

/// Opens the initial TCP session used by a direct connection or a proxy chain.
pub trait Dialer: Send + Sync {
    /// Opens the initial stream to `destination`. Use [`Session::from_tcp_stream`]
    /// when callers need access to the underlying socket addresses, as SOCKS5 UDP does.
    fn connect(
        &self,
        destination: &Destination,
    ) -> impl Future<Output = io::Result<Session>> + Send;
}

/// Uses the system's TCP sockets and hostname resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDialer;

impl Dialer for SystemDialer {
    async fn connect(&self, destination: &Destination) -> io::Result<Session> {
        let socket = match destination {
            Destination::Ip(address) => TcpStream::connect(address).await,
            Destination::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await,
        }?;
        Session::from_tcp_stream(socket)
    }
}

/// A connected stream, including any bytes read ahead during a proxy handshake.
pub struct Session {
    stream: SessionStream,
    read_ahead: Bytes,
    bound_addr: SocketAddr,
    pub(crate) tcp_control: Option<SocketControl>,
    _lease: Option<Box<dyn Send>>,
}

#[derive(Clone)]
pub(crate) struct SocketControl {
    #[cfg(target_os = "linux")]
    pub(crate) fd: std::sync::Arc<std::os::fd::OwnedFd>,
}

enum SessionStream {
    Tcp(TcpStream),
    Wrapped(Box<dyn ByteStream>),
}

trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}

impl Session {
    /// Wraps a connected TCP socket supplied by a platform or custom dialer.
    pub fn from_tcp_stream(socket: TcpStream) -> io::Result<Self> {
        let bound_addr = socket.local_addr()?;
        Ok(Self {
            stream: SessionStream::Tcp(socket),
            read_ahead: Bytes::new(),
            bound_addr,
            tcp_control: None,
            _lease: None,
        })
    }

    /// Wraps a logical or encrypted byte stream with a caller-supplied bound address.
    pub fn from_stream(
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        bound_addr: SocketAddr,
    ) -> Self {
        Self {
            stream: SessionStream::Wrapped(Box::new(stream)),
            read_ahead: Bytes::new(),
            bound_addr,
            tcp_control: None,
            _lease: None,
        }
    }

    pub(crate) fn hold(mut self, lease: impl Send + 'static) -> Self {
        self._lease = Some(Box::new(lease));
        self
    }

    /// Retains control of the underlying Linux TCP socket while protocol
    /// wrappers take ownership of this stream. Other platforms have no handle.
    pub fn retain_tcp_control(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if self.tcp_control.is_none()
            && let SessionStream::Tcp(socket) = &self.stream
        {
            use std::os::fd::AsFd;
            let fd = socket.as_fd().try_clone_to_owned()?;
            self.tcp_control = Some(SocketControl {
                fd: std::sync::Arc::new(fd),
            });
        }
        Ok(())
    }

    fn io_mut(&mut self) -> Pin<&mut dyn ByteStream> {
        match &mut self.stream {
            SessionStream::Tcp(socket) => Pin::new(socket),
            SessionStream::Wrapped(stream) => Pin::new(stream.as_mut()),
        }
    }

    pub(crate) fn prepend_read_ahead(&mut self, prefix: Bytes) {
        if prefix.is_empty() {
            return;
        }
        if self.read_ahead.is_empty() {
            self.read_ahead = prefix;
        } else {
            let mut combined = BytesMut::with_capacity(prefix.len() + self.read_ahead.len());
            combined.extend_from_slice(&prefix);
            combined.extend_from_slice(&self.read_ahead);
            self.read_ahead = combined.freeze();
        }
    }

    pub(crate) fn set_bound_addr(&mut self, address: Option<SocketAddr>) {
        self.bound_addr = address.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    }

    /// Returns the bound address for this session. For a proxied stream this may
    /// be the address reported by the proxy rather than a local socket address.
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub(crate) fn socket_addresses(&self) -> io::Result<(SocketAddr, SocketAddr)> {
        match &self.stream {
            SessionStream::Tcp(socket) => Ok((socket.local_addr()?, socket.peer_addr()?)),
            SessionStream::Wrapped(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SOCKS5 UDP requires a direct TCP control socket",
            )),
        }
    }
}

impl AsyncRead for Session {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_ahead.is_empty() {
            return self.io_mut().poll_read(cx, buf);
        }
        let count = buf.remaining().min(self.read_ahead.len());
        buf.put_slice(&self.read_ahead[..count]);
        if count == self.read_ahead.len() {
            self.read_ahead = Bytes::new();
        } else {
            self.read_ahead.advance(count);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Session {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.io_mut().poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io_mut().poll_flush(cx)
    }

    fn is_write_vectored(&self) -> bool {
        match &self.stream {
            SessionStream::Tcp(socket) => socket.is_write_vectored(),
            SessionStream::Wrapped(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.io_mut().poll_write_vectored(cx, data)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io_mut().poll_shutdown(cx)
    }
}

/// Copies bytes in both directions until both sides reach EOF or an I/O error
/// occurs. On EOF in one direction it shuts down the corresponding writer
/// and continues copying in the other direction.
pub async fn relay(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    upstream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> io::Result<()> {
    tokio::io::copy_bidirectional(client, upstream).await?;
    Ok(())
}
