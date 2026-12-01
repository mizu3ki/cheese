use std::{future::Future, io, net::SocketAddr, sync::Arc};

use cheeze_tls::{Server, TimeProvider};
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
    settings: Arc<InboundSettings>,
}

struct InboundSettings {
    kind: InboundKind,
    tag: String,
    users: Vec<Credentials>,
    tls: Option<Server>,
}

impl InboundSettings {
    async fn serve<F, U>(
        &self,
        client: TcpStream,
        connect: impl Fn(ConnectRequest) -> F + Clone,
        exchange: Option<impl Fn(SocketAddr, ConnectRequest, Vec<u8>) -> U>,
    ) -> io::Result<()>
    where
        F: Future<Output = Result<Session, ConnectError>>,
        U: Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'static,
    {
        match (self.kind, &self.tls) {
            (InboundKind::Socks, _) => match exchange {
                Some(exchange) => {
                    socks5::serve_with_udp(client, &self.users, connect, exchange).await
                }
                None => socks5::serve_with_auth(client, &self.users, connect).await,
            },
            (InboundKind::Http, None) => http::serve_with_auth(client, &self.users, connect).await,
            (InboundKind::Http, Some(tls)) => {
                http::serve_with_tls(client, &self.users, connect, tls).await
            }
        }
    }
}

impl Inbound {
    pub async fn bind(
        options: InboundConfig,
        clock: Option<Arc<dyn TimeProvider>>,
    ) -> io::Result<Self> {
        let tls = options
            .tls
            .as_ref()
            .map(|tls| {
                http::server_tls_with_time(&tls.certificate_path, &tls.key_path, clock).map_err(
                    |error| {
                        io::Error::new(
                            error.kind(),
                            format!("inbound {:?} TLS: {error}", options.tag),
                        )
                    },
                )
            })
            .transpose()?;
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
            settings: Arc::new(InboundSettings {
                kind: options.kind,
                tag: options.tag,
                users: options.users,
                tls,
            }),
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
        tracing::info!(inbound = self.settings.kind.name(), tag = self.settings.tag, listen = %self.local_addr()?, "proxy listener started");
        let mut clients = JoinSet::new();
        let result = loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break Ok(()),
                Some(result) = clients.join_next(), if !clients.is_empty() => {
                    if let Err(error) = result {
                        tracing::warn!(tag = self.settings.tag, %error, "proxy connection task failed");
                    }
                }
                accepted = self.listener.accept() => {
                    let (client, peer) = match accepted {
                        Ok(connection) => connection,
                        Err(error) => break Err(io::Error::new(
                            error.kind(),
                            format!("accept on inbound {:?}: {error}", self.settings.tag),
                        )),
                    };
                    let state = Arc::clone(&state);
                    let settings = Arc::clone(&self.settings);
                    clients.spawn(async move {
                        let shared = &*state;
                        let tag = settings.tag.as_str();
                        let state_ref = &state;
                        let connect = |request| async move {
                            state_ref.connect(tag, peer, request).await
                        };
                        let exchange = shared.router.rules.has_action(cheeze_rules::ActionKind::HijackDns).then_some(|source, request, packet| {
                            let state = state.clone();
                            let settings = settings.clone();
                            async move { state.dns_packet(&settings.tag, source, request, packet).await }
                        });
                        if let Err(error) = settings.serve(client, connect, exchange).await {
                            tracing::debug!(tag = settings.tag, %peer, %error, "proxy connection ended");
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
