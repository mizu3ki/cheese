//! TCP proxy service driven by the Route rule program.

mod dns;
mod fetch;
mod inbound;
mod ntp;
mod outbound;
mod router;

use std::{future::Future, io, net::SocketAddr, sync::Arc};

use cheeze_rules::{Network, RuleKind, RuleProgram};
use cheeze_transport::tcp::{ConnectError, ConnectRequest, Dialer, Session, SystemDialer};
pub use fetch::FetchClient;
use tokio::{sync::watch, task::JoinSet};

use crate::config::{Config, NtpConfig};
use inbound::Inbound;
use outbound::Outbounds;
use router::{RouteError, Router};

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

impl<D: Dialer> State<D> {
    async fn connect(
        &self,
        inbound_tag: &str,
        peer: SocketAddr,
        request: ConnectRequest,
    ) -> Result<Session, ConnectError> {
        let selection = self
            .router
            .select(
                Some((inbound_tag, peer)),
                &request.destination,
                request.auth_user.as_deref(),
                Network::Tcp,
                None,
            )
            .await
            .map_err(|error| match error {
                RouteError::Rejected => ConnectError::Rejected,
                RouteError::Unavailable => ConnectError::Unavailable,
                RouteError::Resolve(error) => ConnectError::Dial(error),
            })?;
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
