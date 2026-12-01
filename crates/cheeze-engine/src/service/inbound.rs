use std::{future::Future, io, net::SocketAddr, sync::Arc};

use cheeze_transport::{
    auth::Credentials,
    http, socks5,
    tcp::{ConnectError, ConnectRequest, Dialer, Session, TcpListener, TcpStream},
};
use tokio::{sync::watch, task::JoinSet};

use super::State;
use crate::config::{InboundConfig, InboundKind};

pub(super) struct Inbound {
    listener: TcpListener,
    options: Arc<InboundConfig>,
}

impl InboundKind {
    async fn serve<F>(
        self,
        client: TcpStream,
        users: &[Credentials],
        connect: impl Fn(ConnectRequest) -> F + Clone,
    ) -> io::Result<()>
    where
        F: Future<Output = Result<Session, ConnectError>>,
    {
        match self {
            Self::Socks => socks5::serve_with_auth(client, users, connect).await,
            Self::Http => http::serve_with_auth(client, users, connect).await,
        }
    }
}

impl Inbound {
    pub async fn bind(options: InboundConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(options.listen).await.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "bind {} inbound {:?} at {}: {error}",
                    options.kind.name(),
                    options.tag,
                    options.listen
                ),
            )
        })?;
        Ok(Self {
            listener,
            options: Arc::new(options),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub async fn run<D: Dialer + 'static>(
        self,
        state: Arc<State<D>>,
        mut shutdown: watch::Receiver<()>,
    ) -> io::Result<()> {
        tracing::info!(inbound = self.options.kind.name(), tag = self.options.tag, listen = %self.local_addr()?, "proxy listener started");
        let mut clients = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break Ok(()),
                Some(result) = clients.join_next(), if !clients.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(tag = self.options.tag, %error, "proxy connection task failed");
                    }
                }
                accepted = self.listener.accept() => {
                    let (client, peer) = match accepted {
                        Ok(connection) => connection,
                        Err(error) => break Err(io::Error::new(
                            error.kind(),
                            format!("accept on inbound {:?}: {error}", self.options.tag),
                        )),
                    };
                    let state = Arc::clone(&state);
                    let options = Arc::clone(&self.options);
                    clients.spawn(async move {
                        let shared = &*state;
                        let tag = options.tag.as_str();
                        let connect = |request| async move {
                            shared.connect(tag, peer, request).await
                        };
                        if let Err(error) = options.kind.serve(client, &options.users, connect).await {
                            tracing::debug!(tag = options.tag, %peer, %error, "proxy connection ended");
                        }
                    });
                }
            }
        };
        drop(self.listener);
        clients.shutdown().await;
        result
    }
}
