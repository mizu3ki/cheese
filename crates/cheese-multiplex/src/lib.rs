//! Pooled sing-box multiplex connections with H2MUX, SMUX and Yamux framing.

mod frame;
mod h2mux;
mod padding;
mod session;
mod stream;

/// TCP Brutal negotiation on a logical stream.
pub mod brutal;

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::Mutex,
};

pub use stream::StreamIo;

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
            _ => Err(invalid("unknown multiplex protocol")),
        }
    }
}

/// Connection and stream limits for sing-box multiplexing.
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

/// A pool of multiplex connections over authenticated byte streams.
pub struct Client {
    options: Options,
    connections: Mutex<Pool>,
}

#[derive(Default)]
struct Pool {
    revision: u64,
    entries: Vec<session::Client>,
}

impl Client {
    /// Creates an empty pool with the specified framing and reuse policy.
    pub fn new(options: Options) -> Self {
        Self {
            options,
            connections: Mutex::default(),
        }
    }

    /// Opens a logical stream and sends its request flags and encoded destination.
    ///
    /// The dial callback is called only when the pool needs a physical connection.
    /// A changed carrier revision retires old connections while their open streams drain.
    /// The returned stream checks the peer's status byte on its first read.
    pub async fn open<F>(
        &self,
        request: Vec<u8>,
        revision: u64,
        dial: impl FnOnce(bool) -> F,
    ) -> io::Result<StreamIo>
    where
        F: Future<Output = io::Result<Carrier>> + Send,
    {
        let mut stream = self.open_inner(revision, dial).await?;
        stream.write_all(&request).await?;
        let bound = stream.bound_addr();
        Ok(StreamIo::new(
            Reply {
                stream,
                ready: false,
            },
            bound,
        ))
    }

    async fn open_inner<F>(
        &self,
        revision: u64,
        dial: impl FnOnce(bool) -> F,
    ) -> io::Result<StreamIo>
    where
        F: Future<Output = io::Result<Carrier>> + Send,
    {
        let mut pool = self.connections.lock().await;
        if pool.revision != revision {
            pool.revision = revision;
            pool.entries.clear();
        }
        let pool = &mut pool.entries;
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
        let Carrier { mut stream, rate } = dial(self.options.brutal.is_some()).await?;
        if self.options.padding {
            let count = fastrand::u16(256..768);
            let mut header = vec![1, self.options.protocol as u8, 1];
            header.extend_from_slice(&count.to_be_bytes());
            header.resize(5 + usize::from(count), 0);
            stream.write_all(&header).await?;
            stream = padding::wrap(stream);
        } else {
            stream.write_all(&[0, self.options.protocol as u8]).await?;
        }
        let connection = session::Client::new(stream, self.options.protocol).await?;
        if let Some(bandwidth) = self.options.brutal {
            let mut stream = connection.open().await?;
            brutal::negotiate(&mut stream, bandwidth, |limit| {
                rate.as_ref().map_or_else(
                    || Err(io::Error::other("TCP Brutal requires a native TCP socket")),
                    |apply| apply(limit),
                )
            })
            .await?;
        }
        let stream = connection.open().await?;
        pool.push(connection);
        Ok(stream)
    }
}

/// The reserved hostname of the physical multiplex carrier.
pub const CARRIER_HOST: &str = "sp.mux.sing-box.arpa";

/// The reserved port of the physical multiplex carrier.
pub const CARRIER_PORT: u16 = 444;

/// An authenticated carrier and its optional native TCP rate control.
pub struct Carrier {
    stream: StreamIo,
    rate: Option<Box<dyn Fn(u64) -> io::Result<()> + Send + Sync>>,
}

impl Carrier {
    /// Takes ownership of an established stream.
    pub fn new(stream: StreamIo) -> Self {
        Self { stream, rate: None }
    }

    /// Registers the callback used to enable native TCP Brutal rate control.
    pub fn with_rate_control(
        mut self,
        apply: impl Fn(u64) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.rate = Some(Box::new(apply));
        self
    }
}

/// Accepts the multiplex handshake and dispatches each logical stream.
pub async fn serve<F>(
    mut stream: StreamIo,
    options: Options,
    handle: impl FnMut(StreamIo) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let version = stream.read_u8().await?;
    let protocol = Protocol::from_wire(stream.read_u8().await?)?;
    if version > 1 {
        return Err(invalid("unsupported multiplex protocol"));
    }
    let is_padded = version == 1 && stream.read_u8().await? != 0;
    if is_padded {
        let len = usize::from(stream.read_u16().await?);
        stream.read_exact(&mut vec![0; len]).await?;
        stream = padding::wrap(stream);
    } else if options.padding {
        return Err(invalid("multiplex requires padding"));
    }
    session::serve(protocol, stream, handle).await
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Reply {
    stream: StreamIo,
    ready: bool,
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
