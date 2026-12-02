mod framed;

use std::{future::Future, io};

use tokio::task::JoinSet;

use crate::{Protocol, StreamIo, h2mux};

pub(super) enum Client {
    H2(h2mux::MuxClient),
    Framed(framed::Connection),
}

impl Client {
    pub(super) async fn new(stream: StreamIo, protocol: Protocol) -> io::Result<Self> {
        match protocol {
            Protocol::H2mux => h2mux::MuxClient::new(stream).await.map(Self::H2),
            _ => Ok(Self::Framed(framed::Connection::start(
                stream, protocol, None,
            ))),
        }
    }

    pub(super) fn active(&self) -> usize {
        match self {
            Self::H2(client) => client.active(),
            Self::Framed(client) => client.active(),
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        match self {
            Self::H2(client) => client.is_closed(),
            Self::Framed(client) => client.is_closed(),
        }
    }

    pub(super) async fn open(&self) -> io::Result<StreamIo> {
        match self {
            Self::H2(client) => client.open().await,
            Self::Framed(client) => client.open(),
        }
    }
}

pub(super) async fn serve<F>(
    protocol: Protocol,
    carrier: StreamIo,
    mut handle: impl FnMut(StreamIo) -> F,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    if let Protocol::H2mux = protocol {
        return h2mux::serve(carrier, handle).await;
    }
    let (send, mut inbound) = tokio::sync::mpsc::channel(framed::MAX_STREAMS);
    let connection = framed::Connection::start(carrier, protocol, Some(send));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            () = connection.closed() => return Ok(()),
            stream = inbound.recv(), if tasks.len() < framed::MAX_STREAMS => {
                let Some(stream) = stream else { return Ok(()) };
                tasks.spawn(handle(stream));
            }
            Some(result) = tasks.join_next() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%error, "multiplex stream ended");
                }
            }
        }
    }
}
