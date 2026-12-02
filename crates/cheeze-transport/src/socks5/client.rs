use crate::{
    auth::Credentials,
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
    udp::{DatagramDialer, DatagramPath},
};
use std::{net::SocketAddr, sync::Arc};
use tokio::time::timeout;

/// Resolves the address of a UDP relay returned by the SOCKS5 server.
pub trait RelayResolver: Send + Sync {
    /// Returns socket address candidates for the relay's hostname and port.
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Open<'a, Vec<SocketAddr>>;
}

/// A SOCKS5 client supporting CONNECT and UDP ASSOCIATE.
/// UDP requires a native TCP control socket from the lower dialer.
pub struct Client {
    /// Carrier used to reach the SOCKS5 server.
    pub lower: Arc<dyn StreamDialer>,
    /// Address of the SOCKS5 server, separate from each requested tunnel target.
    pub server: Destination,
    /// Optional credentials for username/password authentication.
    pub credentials: Option<Credentials>,
    /// Resolver for relay addresses returned as domain names.
    pub resolver: Arc<dyn RelayResolver>,
}
impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let session = self.lower.open_stream(&self.server, opts).await?;
            timeout(
                opts.handshake_timeout,
                super::connect_over_with_auth(session, target, self.credentials.as_ref()),
            )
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
            tracing::debug!("opening SOCKS5 UDP association");
            let session = self.lower.open_stream(&self.server, opts).await?;
            let relay = timeout(
                opts.handshake_timeout,
                super::udp_associate_with(
                    session,
                    self.credentials.as_ref(),
                    async |host, port| self.resolver.resolve(host, port).await,
                ),
            )
            .await??;
            Ok(DatagramPath::Proxy(Box::new(relay), target.clone()))
        })
    }
}
