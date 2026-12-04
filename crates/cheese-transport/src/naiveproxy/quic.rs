use std::{future::Future, io, sync::Arc, time::Duration};

use bytes::{Buf, Bytes};
use quinn::{Endpoint, TokioRuntime, crypto::rustls::QuicServerConfig};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

use super::{padding, server::Context};
use crate::{auth::Credentials, inbound::Handler, quic, tcp::Session};

/// NaiveProxy HTTP/3 listener.
pub struct QuicServer {
    endpoint: Endpoint,
    users: Arc<[Credentials]>,
    handshake_timeout: Duration,
    udp_idle: Option<Duration>,
}

impl QuicServer {
    /// Wraps the bound UDP socket in a QUIC endpoint using HTTP/3 ALPN.
    pub fn new(
        socket: tokio::net::UdpSocket,
        mut tls: cheese_tls::ServerConfig,
        users: Arc<[Credentials]>,
        handshake_timeout: Option<Duration>,
        udp_idle: Option<Duration>,
    ) -> io::Result<Self> {
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = Endpoint::new(
            Default::default(),
            Some(config),
            socket.into_std()?,
            Arc::new(TokioRuntime),
        )?;
        Ok(Self {
            endpoint,
            users,
            handshake_timeout: handshake_timeout.unwrap_or(Duration::from_secs(10)),
            udp_idle,
        })
    }

    /// Serves HTTP/3 CONNECT requests until shutdown.
    pub async fn serve(
        self,
        handler: impl Handler + Clone + 'static,
        shutdown: impl Future<Output = ()>,
    ) {
        quic::serve_until(
            self.endpoint,
            "naive",
            None,
            self.handshake_timeout,
            move |connection, peer| {
                let context = Context {
                    peer,
                    users: self.users.clone(),
                    handler: handler.clone(),
                    idle: self.udp_idle,
                };
                serve_connection(connection, context)
            },
            shutdown,
        )
        .await;
    }
}

async fn serve_connection<H: Handler + Clone + 'static>(
    connection: quinn::Connection,
    context: Context<H>,
) -> io::Result<()> {
    let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .map_err(io::Error::other)?;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            next = h3.accept() => {
                let Some(request) = next.map_err(io::Error::other)? else { return Ok(()) };
                let context = context.clone();
                requests.spawn(async move {
                    let (request, stream) = request.resolve_request().await.map_err(io::Error::other)?;
                    serve_request(request, stream, context).await
                });
            }
            Some(result) = requests.join_next(), if !requests.is_empty() => {
                if let Err(error) = result.map_err(io::Error::other).flatten() {
                    tracing::debug!(%error, "Naive HTTP/3 request ended");
                }
            }
        }
    }
}

async fn serve_request<H: Handler>(
    request: hyper::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    context: Context<H>,
) -> io::Result<()> {
    let (reply, tunnel, padded) = context.prepare(&request).await;
    stream
        .send_response(reply)
        .await
        .map_err(io::Error::other)?;
    let Some(tunnel) = tunnel else {
        return stream.finish().await.map_err(io::Error::other);
    };
    let (client, carrier) = tokio::io::duplex(32 * 1024);
    let (mut read, mut write) = tokio::io::split(carrier);
    let (mut send, mut receive) = stream.split();
    let read_from_h3 = async {
        while let Some(mut chunk) = receive.recv_data().await.map_err(io::Error::other)? {
            while chunk.has_remaining() {
                let data = chunk.chunk();
                write.write_all(data).await?;
                let count = data.len();
                chunk.advance(count);
            }
        }
        write.shutdown().await
    };
    let write_to_h3 = async {
        let mut buffer = [0; 16 * 1024];
        loop {
            let count = read.read(&mut buffer).await?;
            if count == 0 {
                return send.finish().await.map_err(io::Error::other);
            }
            send.send_data(Bytes::copy_from_slice(&buffer[..count]))
                .await
                .map_err(io::Error::other)?;
        }
    };
    let stream = Session::from_stream(padding::Padded::new(client, padded), context.peer);
    tokio::try_join!(read_from_h3, write_to_h3, tunnel.relay(stream, context))?;
    Ok(())
}
