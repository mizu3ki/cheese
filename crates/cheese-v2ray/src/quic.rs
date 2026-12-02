//! V2Ray byte streams opened over a persistent bidirectional QUIC connection.

use std::{
    future::Future,
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
};

use quinn::{
    Connection, Endpoint, TokioRuntime,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use tokio::{io::join, sync::Mutex, task::JoinSet};

use crate::StreamIo;

/// Caches the connection used to open outbound V2Ray streams.
pub struct Client {
    config: quinn::ClientConfig,
    link: Mutex<Option<Link>>,
}

struct Link {
    revision: u64,
    endpoint: Endpoint,
    connection: Connection,
}

impl Client {
    /// Prepares client TLS, defaulting to the V2Ray QUIC ALPN.
    pub fn new(mut tls: cheese_tls::ClientConfig) -> io::Result<Self> {
        if tls.alpn_protocols.is_empty() {
            tls.alpn_protocols.push(b"h3".to_vec());
        }
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        Ok(Self {
            config: quinn::ClientConfig::new(Arc::new(crypto)),
            link: Mutex::default(),
        })
    }

    /// Opens a stream, connecting through the supplied dialer when the carrier revision changes.
    pub async fn open(
        &self,
        revision: u64,
        connect: impl AsyncFnOnce(quinn::ClientConfig) -> io::Result<(Endpoint, Connection)>,
    ) -> io::Result<(StreamIo, SocketAddr)> {
        let (endpoint, connection) = {
            let mut link = self.link.lock().await;
            if link.as_ref().is_none_or(|link| {
                link.revision != revision || link.connection.close_reason().is_some()
            }) {
                let (endpoint, connection) = connect(self.config.clone()).await?;
                *link = Some(Link {
                    revision,
                    endpoint,
                    connection,
                });
            }
            let link = link.as_ref().expect("QUIC connection established");
            (link.endpoint.clone(), link.connection.clone())
        };
        let (send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
        let local = endpoint.local_addr()?;
        Ok((StreamIo::new(join(receive, send)).hold(endpoint), local))
    }
}

/// Starts a V2Ray QUIC endpoint on an already bound UDP socket.
pub fn bind(socket: UdpSocket, mut tls: cheese_tls::ServerConfig) -> io::Result<Endpoint> {
    if tls.alpn_protocols.is_empty() {
        tls.alpn_protocols.push(b"h3".to_vec());
    }
    let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    Endpoint::new(
        Default::default(),
        Some(config),
        socket,
        Arc::new(TokioRuntime),
    )
}

/// Dispatches bidirectional streams from an accepted connection and reports the negotiated ALPN.
pub async fn serve<F>(
    connection: Connection,
    mut handle: impl FnMut(StreamIo, Option<Arc<[u8]>>) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let alpn = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .map(Arc::<[u8]>::from);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            next = connection.accept_bi(), if tasks.len() < 256 => {
                let (send, receive) = next.map_err(io::Error::other)?;
                tasks.spawn(handle(StreamIo::new(join(receive, send)), alpn.clone()));
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%error, "V2Ray QUIC stream ended");
                }
            }
        }
    }
}
