//! V2Ray QUIC carriers over composable datagram paths.

use std::{io, sync::Arc, time::Duration};

use tokio::time::timeout;

use crate::{
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
    udp::DatagramDialer,
};

/// V2Ray QUIC carrier that opens one bidirectional stream per transport request.
pub struct QuicDialer {
    lower: Arc<dyn DatagramDialer>,
    carrier: cheese_v2ray::quic::Client,
    name: String,
    handshake_timeout: Option<Duration>,
}

impl QuicDialer {
    /// Prepares the QUIC client. The carrier connects when it opens its first stream.
    pub fn new(
        lower: Arc<dyn DatagramDialer>,
        tls: cheese_tls::ClientConfig,
        name: String,
    ) -> io::Result<Self> {
        Ok(Self {
            lower,
            carrier: cheese_v2ray::quic::Client::new(tls)?,
            name,
            handshake_timeout: None,
        })
    }

    /// Sets the time permitted for the carrier's QUIC handshake.
    pub fn with_handshake_timeout(mut self, duration: Option<Duration>) -> Self {
        self.handshake_timeout = duration;
        self
    }

    async fn open(&self, server: &Destination, opts: DialOptions) -> io::Result<Session> {
        let (stream, local) = self
            .carrier
            .open(
                crate::stream::route_revision().unwrap_or_default(),
                async |config| {
                    let targets =
                        timeout(opts.socket_timeout, self.lower.targets(server)).await??;
                    crate::quic::race(targets, |target| {
                        let config = config.clone();
                        async move {
                            let path = timeout(
                                opts.socket_timeout,
                                self.lower.open_datagram(&target, opts),
                            )
                            .await??;
                            crate::quic::connect(path, &config, &self.name, self.handshake_timeout)
                                .await
                        }
                    })
                    .await
                },
            )
            .await?;
        Ok(Session::from_stream(stream, local))
    }
}

impl StreamDialer for QuicDialer {
    fn open_stream<'a>(&'a self, server: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let budget = opts
                .handshake_timeout
                .max(self.handshake_timeout.unwrap_or_default());
            timeout(budget, self.open(server, opts)).await?
        })
    }
}
