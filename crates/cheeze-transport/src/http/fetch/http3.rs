mod socks;

use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Buf, Bytes};
use futures_util::stream;
use h3::{client::SendRequest, error::Code};
use hyper::http::uri::Authority;
use quinn::{ClientConfig, Connection, Endpoint, crypto::rustls::QuicClientConfig};
use tokio::{
    io::AsyncWrite,
    net::lookup_host,
    sync::{Mutex, OnceCell},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use url::Url;

use super::{destination, invalid, redirect, request, tls_name, write_body};
use crate::{tcp::Destination, udp};

type Sender = SendRequest<h3_quinn::OpenStreams, Bytes>;
const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Default)]
pub(super) struct Client {
    config: OnceCell<ClientConfig>,
    sessions: Mutex<HashMap<Authority, Http3Connection>>,
}

struct Http3Connection {
    _endpoint: Endpoint,
    connection: Connection,
    sender: Sender,
    driver: JoinHandle<()>,
}

impl Http3Connection {
    fn is_open(&self) -> bool {
        self.connection.close_reason().is_none() && !self.driver.is_finished()
    }
}

impl Drop for Http3Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Client {
    pub(super) async fn request(
        &self,
        url: &Url,
        referer: Option<&str>,
        output: &mut (impl AsyncWrite + Unpin),
        dialer: &impl udp::Dialer,
    ) -> io::Result<Option<Url>> {
        let target = destination(url)?;
        let request = request(url, referer, ())?;
        let authority = request
            .uri()
            .authority()
            .cloned()
            .ok_or_else(|| invalid("URL has no host"))?;
        let mut sender = self
            .sender(authority, target, tls_name(url), dialer)
            .await?;
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        stream.finish().await.map_err(io::Error::other)?;
        let response = loop {
            let response = stream.recv_response().await.map_err(io::Error::other)?;
            if !response.status().is_informational() {
                break response;
            }
        };
        if let Some(redirect) = redirect(url, response.status(), response.headers())? {
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            return Ok(Some(redirect));
        }
        let body = stream::try_unfold(stream, |mut stream| async move {
            if let Some(mut data) = stream.recv_data().await.map_err(io::Error::other)? {
                let size = data.remaining();
                Ok(Some((data.copy_to_bytes(size), stream)))
            } else {
                stream.recv_trailers().await.map_err(io::Error::other)?;
                Ok(None)
            }
        });
        write_body(response.status(), response.headers(), body, output).await?;
        Ok(None)
    }

    async fn sender(
        &self,
        authority: Authority,
        target: Destination,
        server_name: &str,
        dialer: &impl udp::Dialer,
    ) -> io::Result<Sender> {
        {
            let mut sessions = self.sessions.lock().await;
            sessions.retain(|_, session| session.is_open());
            if let Some(session) = sessions.get(&authority) {
                return Ok(session.sender.clone());
            }
        }

        let path = dialer.open_udp().await?;
        let config = self
            .config
            .get_or_try_init(async || {
                let mut tls = cheeze_tls::client_config(None)?;
                tls.alpn_protocols.push(b"h3".to_vec());
                let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
                Ok::<_, io::Error>(ClientConfig::new(Arc::new(crypto)))
            })
            .await?;
        let (endpoint, connection) = match path {
            udp::Outbound::Direct => connect(config, target, server_name).await?,
            udp::Outbound::Socks5(association) => {
                let (endpoint, remote) = socks::endpoint(association, target)?;
                connect_endpoint(config.clone(), endpoint, remote, server_name).await?
            }
        };
        let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            driver.wait_idle().await;
        });
        let session = Http3Connection {
            _endpoint: endpoint,
            connection,
            sender,
            driver,
        };
        let mut sessions = self.sessions.lock().await;
        if let Some(existing) = sessions.get(&authority).filter(|session| session.is_open()) {
            return Ok(existing.sender.clone());
        }
        let sender = session.sender.clone();
        sessions.insert(authority, session);
        Ok(sender)
    }
}

async fn connect(
    config: &ClientConfig,
    target: Destination,
    server_name: &str,
) -> io::Result<(Endpoint, Connection)> {
    let addresses = match target {
        Destination::Ip(address) => vec![address],
        Destination::Domain(host, port) => lookup_host((host.as_str(), port)).await?.collect(),
    };
    let mut attempts = JoinSet::new();
    // Try both address families so a missing UDP path on one does not block the other.
    for remote in addresses {
        let config = config.clone();
        let server_name = server_name.to_owned();
        attempts.spawn(async move { connect_addr(config, remote, &server_name).await });
    }
    let mut error = io::Error::new(io::ErrorKind::NotFound, "host resolved to no addresses");
    while let Some(result) = attempts.join_next().await {
        match result.map_err(io::Error::other)? {
            Ok(connection) => return Ok(connection),
            Err(failed) => error = failed,
        }
    }
    Err(error)
}

async fn connect_addr(
    config: ClientConfig,
    remote: SocketAddr,
    server_name: &str,
) -> io::Result<(Endpoint, Connection)> {
    let local = match remote {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => ([0; 8], 0).into(),
    };
    connect_endpoint(config, Endpoint::client(local)?, remote, server_name).await
}

async fn connect_endpoint(
    config: ClientConfig,
    endpoint: Endpoint,
    remote: SocketAddr,
    server_name: &str,
) -> io::Result<(Endpoint, Connection)> {
    let connecting = endpoint
        .connect_with(config, remote, server_name)
        .map_err(io::Error::other)?;
    let connection = timeout(QUIC_HANDSHAKE_TIMEOUT, connecting)
        .await?
        .map_err(|error| io::Error::other(format!("QUIC handshake with {remote}: {error}")))?;
    Ok((endpoint, connection))
}
