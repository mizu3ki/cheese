//! TCP proxy service driven by the Route rule program.

mod inbound;
mod outbound;
mod router;

use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use cheeze_transport::tcp::{ConnectError, ConnectRequest, Dialer, Session, SystemDialer};
use tokio::{sync::watch, task::JoinSet, time::timeout};

use crate::{
    config::Config,
    rules::{RuleKind, RuleProgram},
};
use inbound::Inbound;
use outbound::Outbounds;
use router::{RouteError, Router};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Service<D = SystemDialer> {
    inbounds: Vec<Inbound>,
    state: Arc<State<D>>,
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
        let outbounds = Outbounds::new(options.outbounds)?;
        let rules = RuleProgram::from_config(config, RuleKind::Route).map_err(invalid)?;
        let mut inbounds = Vec::with_capacity(options.inbounds.len());
        for inbound in options.inbounds {
            inbounds.push(Inbound::bind(inbound).await?);
        }
        Ok(Self {
            inbounds,
            state: Arc::new(State {
                router: Router { rules, outbounds },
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
        let (stop, signal) = watch::channel(());
        let mut listeners = JoinSet::new();
        for inbound in self.inbounds {
            listeners.spawn(inbound.run(Arc::clone(&self.state), signal.clone()));
        }
        let mut result = tokio::select! {
            result = shutdown => result,
            Some(result) = listeners.join_next() => result.map_err(io::Error::other).flatten(),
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
        let (outbound, target) = self
            .router
            .select(
                inbound_tag,
                peer,
                &request.destination,
                request.auth_user.as_deref(),
            )
            .map_err(|error| match error {
                RouteError::Rejected => ConnectError::Rejected,
                RouteError::Unavailable => ConnectError::Unavailable,
            })?;
        timeout(
            CONNECT_TIMEOUT,
            self.router
                .outbounds
                .connect_tcp(&self.dialer, outbound, &target),
        )
        .await
        .map_err(io::Error::from)
        .and_then(|result| result)
        .map_err(ConnectError::Dial)
    }
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}
