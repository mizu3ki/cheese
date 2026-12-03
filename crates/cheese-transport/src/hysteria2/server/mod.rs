mod h3_transport;
mod masquerade;
pub use masquerade::Masquerade;
mod udp;

use std::{io, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use hyper::{Method, Request, Response};
use quinn::{Connection, Endpoint, crypto::rustls::QuicServerConfig};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::timeout,
};

use crate::{
    inbound::Handler,
    stream::StreamDialer,
    tcp::{self, ConnectRequest},
};

use super::{
    ALPN, AUTH, AUTH_OK, BANDWIDTH, Bandwidth, HANDSHAKE_TIMEOUT, QuicOptions, UDP, invalid, wire,
};

/// A Hysteria 2 listener that owns a bound QUIC endpoint and serves multiple clients.
pub struct Server {
    endpoint: Endpoint,
    options: Arc<ServerOptions>,
    realm: Option<super::realm::Server>,
}

/// Password credential and routing identity for an accepted Hysteria 2 user.
#[derive(Clone)]
pub struct User {
    /// Name made available to routing for authenticated requests.
    pub name: String,
    /// Password matched against the client's HTTP/3 authentication header.
    pub password: String,
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Authentication, masquerade, and QUIC settings for a Hysteria 2 inbound.
#[derive(Clone, Debug, Default)]
pub struct ServerOptions {
    /// Accepted users. The first matching password supplies the routing identity.
    pub users: Vec<User>,
    /// Server bandwidth settings used in congestion negotiation.
    pub bandwidth: Bandwidth,
    /// Requests automatic congestion control when no receive limit is set.
    /// With a nonzero receive limit, clients must advertise a nonzero receive rate.
    pub ignore_client_bandwidth: bool,
    /// Response for HTTP/3 requests that do not authenticate as Hysteria 2.
    pub masquerade: Masquerade,
    /// QUIC connection and transport limits.
    pub quic: QuicOptions,
    /// Optional deadline for an incoming QUIC handshake.
    pub handshake_timeout: Option<std::time::Duration>,
    /// Optional packet obfuscation for all traffic on the listening socket.
    pub obfs: Option<super::Obfuscation>,
    /// Idle lifetime of a UDP session. Defaults to five minutes.
    pub udp_timeout: Option<std::time::Duration>,
    /// Optional rendezvous registration and peer discovery.
    pub realm: Option<super::RealmOptions>,
}

impl Server {
    /// Binds the UDP listener and configures its QUIC endpoint with HTTP/3 ALPN.
    /// Accepting and routing connections begins in [`Self::serve_until`].
    pub fn bind(
        address: SocketAddr,
        tls: cheese_tls::ServerConfig,
        options: ServerOptions,
    ) -> io::Result<Self> {
        Self::bind_with_options(address, tls, options, &Default::default())
    }

    /// Binds the Hysteria 2 endpoint using the shared listener socket settings.
    pub fn bind_with_options(
        address: SocketAddr,
        mut tls: cheese_tls::ServerConfig,
        options: ServerOptions,
        socket: &crate::socket::Options,
    ) -> io::Result<Self> {
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let crypto = QuicServerConfig::try_from(tls).map_err(invalid)?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(Arc::new(options.quic.transport()?));
        let socket = socket.bind_std_udp(address)?;
        let (realm, socket) = if let Some(options) = &options.realm {
            let (realm, socket) = super::realm::Server::bind(socket, options.clone())?;
            (Some(realm), socket)
        } else {
            (None, super::socket::direct(socket)?)
        };
        let endpoint = super::socket::endpoint(
            socket,
            Default::default(),
            Some(config),
            options.obfs.clone(),
            None,
        )?;
        Ok(Self {
            endpoint,
            options: Arc::new(options),
            realm,
        })
    }

    /// Selects a resolver for hostnames in the Realm listener's STUN configuration.
    pub fn with_stun_resolver(mut self, resolver: Arc<dyn crate::socks5::RelayResolver>) -> Self {
        if let Some(realm) = &mut self.realm {
            realm.resolver = Some(resolver);
        }
        self
    }

    /// Returns the listener's actual bound UDP address, including any assigned port.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Accepts and authenticates QUIC connections until `shutdown` resolves or
    /// the endpoint stops accepting. The handler routes TCP and UDP traffic.
    /// The supplied `dialer` serves HTTP masquerade proxy requests.
    ///
    /// When serving ends, closes the endpoint, stops connection tasks, and waits
    /// for the endpoint to become idle.
    pub async fn serve_until(
        self,
        handler: impl Handler + 'static,
        dialer: Arc<dyn StreamDialer>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let handler = Arc::new(handler);
        let options = self.options;
        let realm_dialer = dialer.clone();
        let accept = crate::quic::serve_until(
            self.endpoint,
            "hysteria2",
            None,
            options.handshake_timeout.unwrap_or(HANDSHAKE_TIMEOUT),
            move |conn, _| serve(conn, options.clone(), handler.clone(), dialer.clone()),
            shutdown,
        );
        if let Some(realm) = self.realm {
            let stop = tokio_util::sync::CancellationToken::new();
            tokio::join!(
                async {
                    accept.await;
                    stop.cancel();
                },
                realm.run(realm_dialer, stop.clone())
            );
        } else {
            accept.await;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Identity {
    name: String,
    send_rate: u64,
}

async fn serve(
    conn: Connection,
    options: Arc<ServerOptions>,
    handler: Arc<impl Handler + 'static>,
    dialer: Arc<dyn StreamDialer>,
) -> io::Result<()> {
    let (proxy, streams) = mpsc::channel(64);
    let (identity, auth) = watch::channel::<Option<Identity>>(None);
    let transport = h3_transport::Transport::new(conn.clone(), proxy);
    let h3 = h3::server::Connection::new(transport)
        .await
        .map_err(io::Error::other)?;
    let tcp = serve_tcp(&conn, auth.clone(), streams, handler.clone());
    let packets = udp::serve(
        &conn,
        auth,
        handler,
        options.udp_timeout.unwrap_or(super::UDP_TIMEOUT),
    );
    tokio::try_join!(
        serve_http(h3, conn.clone(), identity, options, dialer),
        tcp,
        packets
    )?;
    Ok(())
}

type H3Connection = h3::server::Connection<h3_transport::Transport, Bytes>;
type H3Stream = h3::server::RequestStream<h3_transport::Stream, Bytes>;

async fn serve_http(
    mut h3: H3Connection,
    conn: Connection,
    identity: watch::Sender<Option<Identity>>,
    options: Arc<ServerOptions>,
    dialer: Arc<dyn StreamDialer>,
) -> io::Result<()> {
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            request = h3.accept(), if requests.len() < 128 => {
                let Some(resolver) = request.map_err(io::Error::other)? else { return Ok(()) };
                let conn = conn.clone();
                let identity = identity.clone();
                let options = options.clone();
                let dialer = dialer.clone();
                requests.spawn(async move {
                    let (request, mut stream) = timeout(HANDSHAKE_TIMEOUT, resolver.resolve_request()).await?
                        .map_err(io::Error::other)?;
                    if let Some(response) = authenticate(&request, &conn, &identity, &options)? {
                        send_response(&mut stream, response, Bytes::new()).await
                    } else {
                        options.masquerade.respond(request, &mut stream, dialer.as_ref()).await
                    }
                });
            }
            Some(result) = requests.join_next(), if !requests.is_empty() => match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%error, "Hysteria 2 HTTP/3 request failed"),
                Err(error) => tracing::warn!(%error, "Hysteria 2 HTTP/3 task failed"),
            },
        }
    }
}

fn authenticate(
    request: &Request<()>,
    conn: &Connection,
    identity: &watch::Sender<Option<Identity>>,
    options: &ServerOptions,
) -> io::Result<Option<Response<()>>> {
    if let Some((user, rate)) = options.authenticate(request) {
        identity.send_if_modified(|identity| {
            if identity.is_some() {
                return false;
            }
            super::congestion::set_rate(conn, rate);
            tracing::debug!(peer = %conn.remote_address(), "Hysteria 2 server authenticated a connection");
            *identity = Some(Identity { name: user.name.clone(), send_rate: rate });
            true
        });
        let rate = identity
            .borrow()
            .as_ref()
            .map_or(rate, |identity| identity.send_rate);
        let response = Response::builder()
            .status(AUTH_OK)
            .header(UDP, "true")
            .header(BANDWIDTH, options.bandwidth_header(rate))
            .header("hysteria-padding", wire::header_padding())
            .body(())
            .map_err(invalid)?;
        return Ok(Some(response));
    }
    Ok(None)
}

async fn send_response(
    stream: &mut H3Stream,
    response: Response<()>,
    body: Bytes,
) -> io::Result<()> {
    stream
        .send_response(response)
        .await
        .map_err(io::Error::other)?;
    if !body.is_empty() {
        stream.send_data(body).await.map_err(io::Error::other)?;
    }
    stream.finish().await.map_err(io::Error::other)
}

impl ServerOptions {
    fn authenticate(&self, request: &Request<()>) -> Option<(&User, u64)> {
        if request.method() != Method::POST
            || request.uri().host() != Some("hysteria")
            || request.uri().path() != "/auth"
        {
            return None;
        }
        let headers = request.headers();
        let provided = headers.get(AUTH)?.as_bytes();
        let user = self
            .users
            .iter()
            .find(|user| bool::from(user.password.as_bytes().ct_eq(provided)))?;
        let receive = headers
            .get(BANDWIDTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or_default();
        if self.ignore_client_bandwidth && self.bandwidth.down != 0 && receive == 0 {
            return None;
        }
        let rate = if self.ignore_client_bandwidth && self.bandwidth.down == 0 {
            0
        } else if self.bandwidth.up == 0 {
            receive
        } else {
            receive.min(self.bandwidth.up)
        };
        Some((user, rate))
    }

    fn bandwidth_header(&self, send_rate: u64) -> String {
        if send_rate == 0 {
            "auto".into()
        } else {
            self.bandwidth.down.to_string()
        }
    }
}

async fn serve_tcp(
    conn: &Connection,
    auth: watch::Receiver<Option<Identity>>,
    mut streams: mpsc::Receiver<h3_transport::Stream>,
    handler: Arc<impl Handler + 'static>,
) -> io::Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            stream = streams.recv() => {
                let Some(stream) = stream else { return Ok(()) };
                let Some(user) = auth.borrow().as_ref().map(|identity| identity.name.clone()) else { continue };
                let peer = conn.remote_address();
                let handler = handler.clone();
                tasks.spawn(async move {
                    if let Err(error) = proxy_tcp(stream, peer, user, handler.as_ref()).await {
                        tracing::debug!(%peer, %error, "Hysteria 2 TCP stream failed");
                    }
                });
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "Hysteria 2 TCP task failed");
                }
            }
        }
    }
}

async fn proxy_tcp(
    mut stream: h3_transport::Stream,
    peer: SocketAddr,
    user: String,
    handler: &impl Handler,
) -> io::Result<()> {
    let destination = timeout(HANDSHAKE_TIMEOUT, wire::read_request(&mut stream)).await??;
    let request = ConnectRequest {
        destination,
        auth_user: Some(user).filter(|user| !user.is_empty()),
    };
    match handler.connect_tcp(peer, request).await {
        Ok(mut upstream) => {
            wire::write_response(&mut stream, None).await?;
            tcp::relay(&mut stream, &mut upstream).await
        }
        Err(error) => {
            tracing::debug!(%peer, ?error, "Hysteria 2 TCP route failed");
            wire::write_response(&mut stream, Some("connection failed")).await?;
            tokio::io::AsyncWriteExt::shutdown(&mut stream).await
        }
    }
}
