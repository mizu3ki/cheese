use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{
    Connection, Endpoint, TokioRuntime,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use tokio::{io::join, sync::Mutex, task::JoinSet, time::timeout};

use crate::{
    inbound::Handler,
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
    udp::DatagramDialer,
};

use super::{Fallback, User};

/// V2Ray QUIC carrier that opens one bidirectional stream per Trojan request.
pub struct Client {
    lower: Arc<dyn DatagramDialer>,
    config: quinn::ClientConfig,
    name: String,
    handshake_timeout: Option<Duration>,
    link: Mutex<Option<(Endpoint, Connection)>>,
}

impl Client {
    /// Prepares the QUIC client. The carrier connects when it opens its first stream.
    pub fn new(
        lower: Arc<dyn DatagramDialer>,
        mut tls: cheeze_tls::ClientConfig,
        name: String,
    ) -> io::Result<Self> {
        if tls.alpn_protocols.is_empty() {
            tls.alpn_protocols.push(b"h3".to_vec());
        }
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        Ok(Self {
            lower,
            config: quinn::ClientConfig::new(Arc::new(crypto)),
            name,
            handshake_timeout: None,
            link: Mutex::default(),
        })
    }

    /// Sets the time permitted for the carrier's QUIC handshake.
    pub fn with_handshake_timeout(mut self, duration: Option<Duration>) -> Self {
        self.handshake_timeout = duration;
        self
    }

    async fn open(&self, server: &Destination, opts: DialOptions) -> io::Result<Session> {
        let (local, connection) = {
            let mut link = self.link.lock().await;
            if link
                .as_ref()
                .is_none_or(|(_, conn)| conn.close_reason().is_some())
            {
                let targets = timeout(opts.socket_timeout, self.lower.targets(server)).await??;
                let next = crate::quic::race(targets, |target| async move {
                    let path =
                        timeout(opts.socket_timeout, self.lower.open_datagram(&target, opts))
                            .await??;
                    crate::quic::connect(path, &self.config, &self.name, self.handshake_timeout)
                        .await
                })
                .await?;
                *link = Some(next);
            }
            let (endpoint, connection) = link.as_ref().expect("QUIC connection established");
            (endpoint.local_addr()?, connection.clone())
        };
        let (send, receive) = connection.open_bi().await.map_err(io::Error::other)?;
        Ok(Session::from_stream(join(receive, send), local))
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, server: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let budget = opts
                .handshake_timeout
                .max(self.handshake_timeout.unwrap_or_default());
            timeout(budget, self.open(server, opts)).await?
        })
    }
}

/// Bound Trojan listener using the V2Ray QUIC carrier.
pub struct Server {
    endpoint: Endpoint,
    users: Arc<[User]>,
    fallback: Arc<Fallback>,
    multiplex: Option<super::MultiplexOptions>,
    handshake_timeout: Option<Duration>,
}

impl Server {
    /// Binds an endpoint and prepares to accept Trojan byte streams over QUIC.
    pub fn bind(
        address: SocketAddr,
        mut tls: cheeze_tls::ServerConfig,
        socket: &crate::socket::Options,
        users: Vec<User>,
        fallback: Fallback,
        multiplex: Option<super::MultiplexOptions>,
    ) -> io::Result<Self> {
        if tls.alpn_protocols.is_empty() {
            tls.alpn_protocols.push(b"h3".to_vec());
        }
        let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = Endpoint::new(
            Default::default(),
            Some(config),
            socket.bind_std_udp(address)?,
            Arc::new(TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            users: users.into(),
            fallback: Arc::new(fallback),
            multiplex,
            handshake_timeout: None,
        })
    }

    /// Sets the time permitted for an incoming QUIC handshake.
    pub fn with_handshake_timeout(mut self, duration: Option<Duration>) -> Self {
        self.handshake_timeout = duration;
        self
    }

    /// Returns the actual socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Routes streams from authenticated Trojan users until shutdown.
    pub async fn serve_until(
        self,
        handler: impl Handler + Clone + 'static,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let handler = Arc::new(handler);
        crate::quic::serve_until(
            self.endpoint,
            "trojan",
            Some(512),
            self.handshake_timeout.unwrap_or(Duration::from_secs(10)),
            move |connection, peer| {
                serve(
                    connection,
                    peer,
                    self.users.clone(),
                    self.fallback.clone(),
                    handler.clone(),
                    self.multiplex,
                )
            },
            shutdown,
        )
        .await;
        Ok(())
    }
}

async fn serve(
    connection: Connection,
    peer: SocketAddr,
    users: Arc<[User]>,
    fallback: Arc<Fallback>,
    handler: Arc<impl Handler + Clone + 'static>,
    multiplex: Option<super::MultiplexOptions>,
) -> io::Result<()> {
    let alpn = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .map(Arc::<[u8]>::from);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            next = connection.accept_bi(), if tasks.len() < 256 => {
                let (send, receive) = next.map_err(io::Error::other)?;
                let users = users.clone();
                let fallback = fallback.clone();
                let handler = handler.clone();
                let alpn = alpn.clone();
                tasks.spawn(async move {
                    let session = Session::from_stream(join(receive, send), peer);
                    super::serve_stream_with_mux(session, peer, alpn.as_deref(), &users, &fallback, &*handler, multiplex).await
                });
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%peer, %error, "Trojan QUIC stream ended");
                }
            }
        }
    }
}
