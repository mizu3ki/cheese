use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{Connection, Endpoint};

use crate::{inbound::Handler, tcp::Session};

use super::{Fallback, User};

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
        tls: cheese_tls::ServerConfig,
        socket: &crate::socket::Options,
        users: Vec<User>,
        fallback: Fallback,
        multiplex: Option<super::MultiplexOptions>,
    ) -> io::Result<Self> {
        let endpoint = cheese_v2ray::quic::bind(socket.bind_std_udp(address)?, tls)?;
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
    cheese_v2ray::quic::serve(connection, move |stream, alpn| {
        let (users, fallback, handler) = (users.clone(), fallback.clone(), handler.clone());
        async move {
            let session = Session::from_stream(stream, peer);
            super::serve_stream_with_mux(
                session,
                peer,
                alpn.as_deref(),
                &users,
                &fallback,
                &*handler,
                multiplex,
            )
            .await
        }
    })
    .await
}
