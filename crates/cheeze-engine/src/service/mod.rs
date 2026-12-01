//! TCP proxy service driven by the Route rule program.

mod dns;
mod fetch;
mod inbound;
mod ntp;
mod outbound;
mod router;

use std::{future::Future, io, net::SocketAddr, sync::Arc};

use cheeze_rules::{MatchContext, Network, RuleKind, RuleProgram};
use cheeze_transport::tcp::{ConnectError, ConnectRequest, Dialer, Session, SystemDialer};
pub use fetch::FetchClient;
use tokio::{io::AsyncWriteExt, sync::watch, task::JoinSet};

use crate::config::{Config, NtpConfig};
use inbound::Inbound;
use outbound::Outbounds;
use router::{RouteDecision, RouteError, Router};

pub struct Service<D = SystemDialer> {
    inbounds: Vec<Inbound>,
    state: Arc<State<D>>,
    ntp: Option<ntp::Service>,
}

struct State<D> {
    router: Router,
    dialer: D,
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
        // Dropping the sender wakes all listener tasks so each can close its clients.
        drop(stop);
        while let Some(listener) = listeners.join_next().await {
            result = result.and(listener.map_err(io::Error::other).flatten());
        }
        result
    }
}

impl<D: Dialer + 'static> State<D> {
    async fn dns_packet(
        &self,
        inbound: &str,
        peer: SocketAddr,
        request: ConnectRequest,
        packet: Vec<u8>,
    ) -> io::Result<Option<Vec<u8>>> {
        let protocol = if dns::ingress::is_dns(&packet) {
            "dns"
        } else {
            ""
        };
        let decision = self
            .router
            .select(
                Some((inbound, peer)),
                &request.destination,
                request.auth_user.as_deref(),
                Network::Udp,
                Some(protocol),
            )
            .await;
        if !matches!(decision, Ok(RouteDecision::HijackDns)) {
            return Ok(None);
        }
        self.router
            .outbounds
            .exchange_dns(
                &packet,
                &MatchContext {
                    inbound: Some(inbound),
                    source_ip: Some(peer.ip()),
                    source_port: peer.port(),
                    auth_user: request.auth_user.as_deref(),
                    network: Some(Network::Udp),
                    protocol: Some("dns"),
                    ..Default::default()
                },
            )
            .await
            .map(Some)
    }

    async fn connect(
        self: &Arc<Self>,
        inbound_tag: &str,
        peer: SocketAddr,
        request: ConnectRequest,
    ) -> Result<Session, ConnectError> {
        let decision = self.tcp_route(inbound_tag, peer, &request, None).await?;
        if !matches!(decision, RouteDecision::Sniff) {
            return self
                .connect_route(inbound_tag, peer, request, decision)
                .await;
        }
        let inbound = inbound_tag.to_owned();
        let state = self.clone();
        Ok(dns::ingress::session(|mut client| async move {
            let mut prefix = Vec::new();
            let known_protocol = dns::ingress::sniff(&mut client, &mut prefix).await;
            let Ok(decision) = state
                .tcp_route(&inbound, peer, &request, Some(known_protocol))
                .await
            else {
                return;
            };
            let Ok(mut upstream) = state.connect_route(&inbound, peer, request, decision).await
            else {
                return;
            };
            if upstream.write_all(&prefix).await.is_ok() {
                let _ = cheeze_transport::tcp::relay(&mut client, &mut upstream).await;
            }
        }))
    }

    async fn tcp_route(
        &self,
        inbound_tag: &str,
        peer: SocketAddr,
        request: &ConnectRequest,
        known_protocol: Option<&str>,
    ) -> Result<RouteDecision, ConnectError> {
        self.router
            .select(
                Some((inbound_tag, peer)),
                &request.destination,
                request.auth_user.as_deref(),
                Network::Tcp,
                known_protocol,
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
        request: ConnectRequest,
        decision: RouteDecision,
    ) -> Result<Session, ConnectError> {
        let selection = match decision {
            RouteDecision::Dial(selection) => selection,
            RouteDecision::HijackDns => {
                return Ok(self
                    .router
                    .outbounds
                    .dns_stream(inbound_tag, peer, request.auth_user));
            }
            RouteDecision::Sniff => return Err(ConnectError::Unavailable),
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

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
