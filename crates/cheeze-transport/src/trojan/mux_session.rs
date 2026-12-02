use std::{
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    sync::Arc,
    task::Poll,
};

use tokio::{
    sync::{mpsc, oneshot},
    task::{AbortHandle, JoinSet},
};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::tcp::Session;

use super::{http2, mux::Protocol};

pub(super) enum Client {
    H2(http2::MuxClient),
    Smux {
        connector: async_smux::MuxConnector<Session>,
        bound: SocketAddr,
        driver: Arc<Driver>,
    },
    Yamux {
        commands: mpsc::Sender<Open>,
        bound: SocketAddr,
        driver: Arc<Driver>,
    },
}

pub(super) struct Driver(AbortHandle);
type Open = oneshot::Sender<Result<yamux::Stream, yamux::ConnectionError>>;

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Client {
    pub(super) async fn new(carrier: Session, protocol: Protocol) -> io::Result<Self> {
        let bound = carrier.bound_addr();
        match protocol {
            Protocol::H2mux => http2::MuxClient::new(carrier).await.map(Self::H2),
            Protocol::Smux => {
                let (connector, acceptor, worker) = async_smux::MuxBuilder::client()
                    .with_connection(carrier)
                    .build();
                drop(acceptor);
                let driver = Arc::new(Driver(tokio::spawn(worker).abort_handle()));
                Ok(Self::Smux {
                    connector,
                    bound,
                    driver,
                })
            }
            Protocol::Yamux => {
                let (commands, inbound) = mpsc::channel(128);
                let driver = Arc::new(Driver(
                    tokio::spawn(drive_yamux(carrier, inbound)).abort_handle(),
                ));
                Ok(Self::Yamux {
                    commands,
                    bound,
                    driver,
                })
            }
        }
    }

    pub(super) fn active(&self) -> usize {
        match self {
            Self::H2(client) => client.active(),
            Self::Smux { driver, .. } | Self::Yamux { driver, .. } => Arc::strong_count(driver) - 1,
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        match self {
            Self::H2(client) => client.is_closed(),
            Self::Smux { driver, .. } | Self::Yamux { driver, .. } => driver.0.is_finished(),
        }
    }

    pub(super) async fn open(&self) -> io::Result<(Session, Option<Arc<Driver>>)> {
        match self {
            Self::H2(client) => client.open().await.map(|stream| (stream, None)),
            Self::Smux {
                connector,
                bound,
                driver,
            } => {
                let stream = connector.connect().map_err(io::Error::other)?;
                Ok((Session::from_stream(stream, *bound), Some(driver.clone())))
            }
            Self::Yamux {
                commands,
                bound,
                driver,
            } => {
                let (response, outcome) = oneshot::channel();
                commands.send(response).await.map_err(io::Error::other)?;
                let stream = outcome
                    .await
                    .map_err(io::Error::other)?
                    .map_err(io::Error::other)?;
                Ok((
                    Session::from_stream(stream.compat(), *bound),
                    Some(driver.clone()),
                ))
            }
        }
    }
}

async fn drive_yamux(carrier: Session, mut commands: mpsc::Receiver<Open>) {
    let mut connection = yamux::Connection::new(
        carrier.compat(),
        yamux::Config::default(),
        yamux::Mode::Client,
    );
    let mut pending = None;
    poll_fn(move |cx| {
        loop {
            if pending.is_none()
                && let Poll::Ready(next) = commands.poll_recv(cx)
            {
                let Some(next) = next else {
                    return Poll::Ready(());
                };
                pending = Some(next);
            }
            if pending.is_some()
                && let Poll::Ready(result) = connection.poll_new_outbound(cx)
            {
                let failed = result.is_err();
                let _ = pending.take().expect("pending request").send(result);
                if failed {
                    return Poll::Ready(());
                }
                continue;
            }
            match connection.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => drop(stream),
                Poll::Ready(Some(Err(_)) | None) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await
}

pub(super) async fn serve<F>(
    protocol: Protocol,
    carrier: Session,
    mut handle: impl FnMut(Session) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let bound = carrier.bound_addr();
    match protocol {
        Protocol::H2mux => http2::serve(None, carrier, handle).await,
        Protocol::Smux => {
            let (connector, mut acceptor, worker) = async_smux::MuxBuilder::server()
                .with_connection(carrier)
                .build();
            drop(connector);
            tokio::pin!(worker);
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut worker => return Ok(()),
                    stream = acceptor.accept(), if tasks.len() < 256 => {
                        let Some(stream) = stream else { return Ok(()) };
                        tasks.spawn(handle(Session::from_stream(stream, bound)));
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        }
        Protocol::Yamux => {
            let mut connection = yamux::Connection::new(
                carrier.compat(),
                yamux::Config::default(),
                yamux::Mode::Server,
            );
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    next = poll_fn(|cx| connection.poll_next_inbound(cx)) => {
                        let Some(stream) = next else { return Ok(()) };
                        let stream = stream.map_err(io::Error::other)?;
                        if tasks.len() < 256 {
                            tasks.spawn(handle(Session::from_stream(stream.compat(), bound)));
                        }
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        }
    }
}
