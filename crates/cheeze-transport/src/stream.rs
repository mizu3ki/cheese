//! Composable outbound byte streams.
use crate::tcp::{Destination, Session};
use std::{future::Future, io, pin::Pin, time::Duration};

/// A boxed, sendable I/O future that may borrow its dialer and destination.
pub type Open<'a, T = Session> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Time budgets for the socket and handshake stages of an outbound operation.
///
/// Each layer applies the relevant timeout to its own work. Callers can apply
/// a separate deadline to the entire chain.
#[derive(Clone, Copy)]
pub struct DialOptions {
    /// Budget for a socket dial or establishment of the underlying path.
    pub socket_timeout: Duration,
    /// Budget for a TLS or proxy handshake.
    pub handshake_timeout: Duration,
}

impl DialOptions {
    /// Default fetch budgets of five seconds for socket setup and fifteen seconds for handshakes.
    pub const FETCH: Self = Self {
        socket_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(15),
    };
}

/// Opens outbound byte streams through direct or proxied transports.
pub trait StreamDialer: Send + Sync {
    /// Opens a stream to the requested destination. A proxy implementation dials
    /// its own server through the lower layer and passes `target` to the proxy.
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a>;
}

/// Adds client-side TLS to streams opened through another dialer.
pub struct TlsDialer {
    /// Dialer that opens the carrier stream to the TLS peer.
    pub lower: std::sync::Arc<dyn StreamDialer>,
    /// TLS settings, including the configured name of the peer to authenticate.
    pub tls: cheeze_tls::Client,
    /// Retains the native TCP socket handle for Linux congestion control.
    pub retain_tcp_control: bool,
}

impl StreamDialer for TlsDialer {
    fn open_stream<'a>(&'a self, peer: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let mut session = self.lower.open_stream(peer, opts).await?;
            if self.retain_tcp_control {
                session.retain_tcp_control()?;
            }
            let deadline = self
                .tls
                .handshake_timeout()
                .unwrap_or(opts.handshake_timeout);
            tokio::time::timeout(deadline, connect_tls(session, &self.tls)).await?
        })
    }
}

async fn connect_tls(session: Session, tls: &cheeze_tls::Client) -> io::Result<Session> {
    let bound = session.bound_addr();
    let control = session.tcp_control.clone();
    let mut stream = Session::from_stream(tls.connect(session).await?, bound);
    stream.tcp_control = control;
    Ok(stream)
}

/// Performs a server-side TLS handshake on an accepted session.
/// Returns the wrapped session with its original bound address and the raw
/// negotiated ALPN bytes, if the peer and server agreed on a protocol.
pub async fn accept_tls(
    session: Session,
    tls: &cheeze_tls::Server,
) -> io::Result<(Session, Option<Vec<u8>>)> {
    let bound = session.bound_addr();
    let control = session.tcp_control.clone();
    let stream = tls.accept(session).await?;
    let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    let mut stream = Session::from_stream(stream, bound);
    stream.tcp_control = control;
    Ok((stream, alpn))
}
