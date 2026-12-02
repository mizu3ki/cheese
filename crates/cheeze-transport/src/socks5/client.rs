use crate::{
    auth::Credentials,
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
    udp::{DatagramDialer, DatagramPath},
};
use std::{net::SocketAddr, sync::Arc};
use tokio::time::timeout;

pub trait RelayResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> Open<'a, Vec<SocketAddr>>;
}

pub struct Client {
    pub lower: Arc<dyn StreamDialer>,
    pub server: Destination,
    pub credentials: Option<Credentials>,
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
