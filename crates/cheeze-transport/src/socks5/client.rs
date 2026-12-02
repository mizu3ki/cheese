use crate::{
    auth::Credentials,
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
    udp::{DatagramDialer, DatagramPath},
};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::time::timeout;

/// Resolves the address of a UDP relay returned by the SOCKS5 server.
pub trait RelayResolver: Send + Sync {
    /// Returns socket address candidates for the relay's hostname and port.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Open<'a, Vec<SocketAddr>>;
}

/// SOCKS protocol version used for outbound CONNECT requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Version {
    /// SOCKS4, resolving destinations locally to IPv4.
    V4,
    /// SOCKS4a, passing domain names to the proxy.
    V4a,
    /// SOCKS5, with optional native UDP ASSOCIATE.
    #[default]
    V5,
}

/// A SOCKS client supporting CONNECT and UDP associations.
pub struct Client {
    /// Carrier used to reach the SOCKS5 server.
    pub lower: Arc<dyn StreamDialer>,
    /// Address of the SOCKS5 server, separate from each requested tunnel target.
    pub server: Destination,
    /// Optional credentials for username/password authentication.
    pub credentials: Option<Credentials>,
    /// SOCKS version used for the handshake.
    pub version: Version,
    /// Optional sing-box UDP-over-TCP extension.
    pub udp_over_tcp: Option<crate::uot::Version>,
    /// Shared socket options for native UDP relay traffic.
    pub udp_socket: Arc<crate::socket::Options>,
    /// Datagram carrier for a relay whose control session uses a proxy detour.
    pub udp_lower: Option<Arc<dyn DatagramDialer>>,
    /// Resolver for relay addresses returned as domain names.
    pub resolver: Arc<dyn RelayResolver>,
}
impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let session = self.lower.open_stream(&self.server, opts).await?;
            timeout(opts.handshake_timeout, async {
                let username = self
                    .credentials
                    .as_ref()
                    .map_or("", |credentials| credentials.username.as_str());
                match (self.version, target) {
                    (Version::V5, _) => {
                        super::connect_over_with_auth(session, target, self.credentials.as_ref())
                            .await
                    }
                    (Version::V4, Destination::Domain(host, port))
                        if crate::uot::Version::inbound(target).is_none() =>
                    {
                        let address = self
                            .resolver
                            .resolve(host, *port)
                            .await?
                            .into_iter()
                            .find(SocketAddr::is_ipv4)
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::AddrNotAvailable,
                                    "SOCKS4 target has no IPv4 address",
                                )
                            })?;
                        super::v4::connect(session, &Destination::Ip(address), username).await
                    }
                    _ => super::v4::connect(session, target, username).await,
                }
            })
            .await?
        })
    }
}
impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            if let Some(version) = self.udp_over_tcp {
                return crate::uot::open(self, target, opts, version).await;
            }
            if self.version != Version::V5 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "native UDP requires SOCKS5",
                ));
            }
            tracing::debug!("opening SOCKS5 UDP association");
            let session = self.lower.open_stream(&self.server, opts).await?;
            if let Some(lower) = &self.udp_lower {
                let relay = timeout(
                    opts.handshake_timeout,
                    super::udp::associate_via(
                        session,
                        &self.server,
                        self.credentials.as_ref(),
                        lower.as_ref(),
                        opts,
                    ),
                )
                .await??;
                return Ok(DatagramPath::Proxy(Box::new(relay), target.clone()));
            }
            let relay = timeout(
                opts.handshake_timeout,
                super::udp_associate_with(
                    session,
                    self.credentials.as_ref(),
                    &self.udp_socket,
                    async |host, port| self.resolver.resolve(host, port).await,
                ),
            )
            .await??;
            Ok(DatagramPath::Proxy(Box::new(relay), target.clone()))
        })
    }
}
