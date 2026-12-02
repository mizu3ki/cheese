//! Composable outbound byte streams.
use crate::tcp::{Destination, Session};
use std::{future::Future, io, pin::Pin, time::Duration};

pub type Open<'a, T = Session> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

#[derive(Clone, Copy)]
pub struct DialOptions {
    pub socket_timeout: Duration,
    pub handshake_timeout: Duration,
}

impl DialOptions {
    pub const FETCH: Self = Self {
        socket_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(15),
    };
}

pub trait StreamDialer: Send + Sync {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a>;
}

pub struct TlsDialer {
    pub lower: std::sync::Arc<dyn StreamDialer>,
    pub tls: cheeze_tls::Client,
}

impl StreamDialer for TlsDialer {
    fn open_stream<'a>(&'a self, peer: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let session = self.lower.open_stream(peer, opts).await?;
            tokio::time::timeout(opts.handshake_timeout, connect_tls(session, &self.tls)).await?
        })
    }
}

async fn connect_tls(session: Session, tls: &cheeze_tls::Client) -> io::Result<Session> {
    let bound = session.bound_addr();
    Ok(Session::from_stream(tls.connect(session).await?, bound))
}

pub async fn accept_tls(
    session: Session,
    tls: &cheeze_tls::Server,
) -> io::Result<(Session, Option<Vec<u8>>)> {
    let bound = session.bound_addr();
    let stream = tls.accept(session).await?;
    let alpn = stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
    Ok((Session::from_stream(stream, bound), alpn))
}
