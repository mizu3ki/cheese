//! Proxy service driven by the Route rule program.

mod dns;
mod fetch;
mod inbound;
mod ntp;
mod outbound;
mod router;
mod session;
mod sniff;
mod udp_forward;

use std::{future::Future, io, net::SocketAddr, sync::Arc};

use cheeze_rules::{ActionKind, Network, RuleKind, RuleProgram};
use cheeze_transport::tcp::{
    ConnectError, ConnectRequest, Destination, Dialer, Session, SystemDialer,
};
pub use fetch::FetchClient;
use tokio::{
    io::AsyncWriteExt,
    sync::{oneshot, watch},
    task::JoinSet,
};

use crate::config::{Config, NtpConfig};
use inbound::Inbound;
pub use inbound::InboundHandler;
use outbound::Outbounds;
use router::{RouteDecision, RouteError, Router};
use sniff::{Sniffer, StreamSniffer};

pub struct Service<D = SystemDialer> {
    inbounds: Vec<Inbound>,
    state: Arc<State<D>>,
    ntp: Option<ntp::Service>,
}

struct State<D> {
    router: Router,
    dialer: D,
    sniff_tcp: bool,
}

impl Service<SystemDialer> {
    /// Builds the Route program and binds all listeners with the system dialer.
    pub async fn bind(config: &Config) -> io::Result<Self> {
        Self::bind_with_dialer(config, SystemDialer).await
    }
}

impl<D: Dialer + 'static> Service<D> {
    /// Binds a service that uses the supplied dialer for initial outbound sockets.
    pub async fn bind_with_dialer(config: &Config, dialer: D) -> io::Result<Self> {
        let options = config.service_config().map_err(invalid)?;
        let ntp = NtpConfig::decode(config.document())
            .map_err(invalid)?
            .map(ntp::Service::new);
        let clock = ntp.as_ref().map(ntp::Service::time_provider);
        let outbounds = Outbounds::with_time(options.outbounds, Some(config), clock.clone())?;
        if let Some(ntp) = &ntp {
            ntp.validate(&outbounds)?;
        }
        let rules = RuleProgram::from_config(config, RuleKind::Route).map_err(invalid)?;
        let sniff_tcp = rules.has_action(ActionKind::Sniff);
        let mut inbounds = Vec::with_capacity(options.inbounds.len());
        for inbound in options.inbounds {
            inbounds.push(Inbound::bind(inbound, clock.clone()).await?);
        }
        Ok(Self {
            inbounds,
            ntp,
            state: Arc::new(State {
                router: Router {
                    rules,
                    outbounds: Arc::new(outbounds),
                },
                dialer,
                sniff_tcp,
            }),
        })
    }

    /// Returns the address of the first configured inbound.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inbounds[0].local_addr()
    }

    /// Returns the bound addresses in configuration order.
    pub fn local_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.inbounds.iter().map(Inbound::local_addr).collect()
    }

    /// Routes an independently hosted inbound through this service's rule program.
    /// The host owns the inbound's listener and association lifetimes.
    pub fn inbound_handler(&self, tag: &str) -> InboundHandler<D> {
        InboundHandler::new(self.state.clone(), tag.into())
    }

    /// Serves connections until shutdown, then closes all listeners and active streams.
    pub async fn run_until(self, shutdown: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        tokio::pin!(shutdown);
        let outbounds = &self.state.router.outbounds;
        let dialer = &self.state.dialer;
        if let Some(ntp) = &self.ntp {
            tokio::select! {
                biased;
                result = &mut shutdown => return result,
                () = ntp.refresh(outbounds, dialer) => {},
            }
        }
        let (stop, signal) = watch::channel(());
        let mut listeners = JoinSet::new();
        for inbound in self.inbounds {
            listeners.spawn(inbound.run(Arc::clone(&self.state), signal.clone()));
        }
        let synchronize = async {
            if let Some(ntp) = &self.ntp {
                ntp.run(outbounds, dialer).await;
            }
            std::future::pending::<io::Result<()>>().await
        };
        let mut result = tokio::select! {
            result = &mut shutdown => result,
            Some(result) = listeners.join_next() => result.map_err(io::Error::other).flatten(),
            result = synchronize => result,
        };
        tracing::info!("proxy service stopping");
        // Dropping the sender wakes all listener tasks so each can close its clients.
        drop(stop);
        while let Some(listener) = listeners.join_next().await {
            result = result.and(listener.map_err(io::Error::other).flatten());
        }
        result
    }
}

impl<D: Dialer + 'static> State<D> {
    async fn connect(
        self: &Arc<Self>,
        inbound_tag: &str,
        peer: SocketAddr,
        request: ConnectRequest,
    ) -> Result<Session, ConnectError> {
        if !self.sniff_tcp {
            let decision = self
                .tcp_route(inbound_tag, peer, &request, &mut None)
                .await?;
            return self
                .connect_route(inbound_tag, peer, &request, decision)
                .await;
        }
        let (ready, outcome) = oneshot::channel();
        let inbound = inbound_tag.to_owned();
        let state = self.clone();
        let bridge = session::bridge(|stream| async move {
            let mut sniffer = StreamSniffer {
                stream,
                prefix: Vec::new(),
                ready: Some(ready),
            };
            let upstream = match state
                .tcp_route(&inbound, peer, &request, &mut sniffer)
                .await
            {
                Ok(decision) => {
                    state
                        .connect_route(&inbound, peer, &request, decision)
                        .await
                }
                Err(error) => Err(error),
            };
            if let Some(ready) = sniffer.ready.take() {
                // No sniff action ran. Let the inbound report any dial error before replying.
                let _ = ready.send(upstream.map(Some));
            } else {
                relay_sniffed(&inbound, peer, &request.destination, &mut sniffer, upstream).await;
            }
        });
        // Keep the bridge alive while routing. Dropping it aborts the routing task.
        Ok(outcome
            .await
            .map_err(|_| ConnectError::Unavailable)??
            .unwrap_or(bridge))
    }

    async fn tcp_route(
        &self,
        inbound_tag: &str,
        peer: SocketAddr,
        request: &ConnectRequest,
        sniffer: &mut impl Sniffer,
    ) -> Result<RouteDecision, ConnectError> {
        self.router
            .select(
                Some((inbound_tag, peer)),
                &request.destination,
                request.auth_user.as_deref(),
                Network::Tcp,
                sniffer,
            )
            .await
            .map_err(|error| match error {
                RouteError::Rejected => ConnectError::Rejected,
                RouteError::Unavailable => ConnectError::Unavailable,
                RouteError::Resolve(error) => ConnectError::Dial(error),
            })
    }

    async fn connect_route(
        &self,
        inbound_tag: &str,
        peer: SocketAddr,
        request: &ConnectRequest,
        decision: RouteDecision,
    ) -> Result<Session, ConnectError> {
        let selection = match decision {
            RouteDecision::Dial(selection) => selection,
            RouteDecision::HijackDns => {
                return Ok(self.router.outbounds.dns_stream(
                    inbound_tag,
                    peer,
                    request.auth_user.clone(),
                ));
            }
        };
        let mut error = io::Error::new(io::ErrorKind::NotFound, "no route target");
        for target in &selection.targets {
            match self
                .router
                .outbounds
                .connect_tcp(&self.dialer, selection.outbound, target)
                .await
            {
                Ok(session) => return Ok(session),
                Err(failed) => error = failed,
            }
        }
        Err(ConnectError::Dial(error))
    }
}

async fn relay_sniffed(
    inbound: &str,
    peer: SocketAddr,
    destination: &Destination,
    sniffer: &mut StreamSniffer,
    upstream: Result<Session, ConnectError>,
) {
    let mut upstream = match upstream {
        Ok(upstream) => upstream,
        Err(ConnectError::Rejected) => return, // Already logged by the router.
        Err(error) => {
            tracing::debug!(inbound, %peer, ?destination, ?error, "TCP connection failed after sniff");
            return;
        }
    };
    if let Err(error) = upstream.write_all(&sniffer.prefix).await {
        tracing::debug!(inbound, %peer, ?destination, %error, "TCP sniff prefix replay failed");
        return;
    }
    if let Err(error) = cheeze_transport::tcp::relay(&mut sniffer.stream, &mut upstream).await {
        tracing::debug!(inbound, %peer, ?destination, %error, "TCP relay failed after sniff");
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
