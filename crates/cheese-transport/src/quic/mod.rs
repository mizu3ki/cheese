use std::{future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, TokioRuntime};
use tokio::{task::JoinSet, time::timeout};

use crate::udp::DatagramPath;

pub(crate) mod socks;
pub(crate) mod tunnel;

/// Direct paths retain every address so the client can race connection attempts.
pub(crate) enum ClientPath {
    Direct(Vec<SocketAddr>, Arc<crate::socket::Options>),
    Proxied {
        socket: Arc<dyn AsyncUdpSocket>,
        remote: SocketAddr,
    },
}

impl ClientPath {
    pub(crate) fn from_outbound(path: DatagramPath, hopping: bool) -> io::Result<Self> {
        let (socket, remote) = match path {
            DatagramPath::Direct(addresses) => return Ok(Self::Direct(addresses, Arc::default())),
            DatagramPath::DirectWith(addresses, options) => {
                return Ok(Self::Direct(addresses, options));
            }
            DatagramPath::Proxy(relay, target) => relay.quic_socket(target, hopping)?,
        };
        Ok(Self::Proxied { socket, remote })
    }
}

/// A UDP association alone does not establish that a candidate answers QUIC.
pub(crate) async fn race<T, F: Future<Output = io::Result<T>>>(
    candidates: Vec<crate::tcp::Destination>,
    attempt: impl Fn(crate::tcp::Destination) -> F,
) -> io::Result<T> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let mut attempts: FuturesUnordered<_> = candidates.into_iter().map(attempt).collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no QUIC destination");
    while let Some(result) = attempts.next().await {
        match result {
            Ok(value) => return Ok(value),
            Err(error) => last = error,
        }
    }
    Err(last)
}

pub(crate) async fn connect(
    path: DatagramPath,
    config: &ClientConfig,
    name: &str,
    handshake_timeout: Option<Duration>,
) -> io::Result<(Endpoint, Connection)> {
    connect_with_opening(path, config, name, None, handshake_timeout)
        .await
        .map(|(endpoint, connection, _)| (endpoint, connection))
}

pub(crate) type EarlyStream = (quinn::SendStream, quinn::RecvStream);

pub(crate) async fn connect_with_opening(
    path: DatagramPath,
    config: &ClientConfig,
    name: &str,
    opening: Option<&[u8]>,
    handshake_timeout: Option<Duration>,
) -> io::Result<(Endpoint, Connection, Option<EarlyStream>)> {
    let handshake_timeout = handshake_timeout.unwrap_or(Duration::from_secs(10));
    match ClientPath::from_outbound(path, false)? {
        ClientPath::Direct(addresses, options) => {
            let attempts = addresses
                .into_iter()
                .map(crate::tcp::Destination::Ip)
                .collect();
            race(attempts, |target| {
                let options = &options;
                async move {
                    let crate::tcp::Destination::Ip(remote) = target else {
                        unreachable!()
                    };
                    let socket = options.bind_std_udp_to(options.source_address(remote), remote)?;
                    let endpoint =
                        Endpoint::new(Default::default(), None, socket, Arc::new(TokioRuntime))?;
                    timeout(
                        handshake_timeout,
                        handshake(endpoint, config, remote, name, opening),
                    )
                    .await?
                }
            })
            .await
        }
        ClientPath::Proxied { socket, remote } => {
            let endpoint = Endpoint::new_with_abstract_socket(
                Default::default(),
                None,
                socket,
                Arc::new(TokioRuntime),
            )?;
            timeout(
                handshake_timeout,
                handshake(endpoint, config, remote, name, opening),
            )
            .await?
        }
    }
}

async fn handshake(
    endpoint: Endpoint,
    config: &ClientConfig,
    remote: SocketAddr,
    name: &str,
    opening: Option<&[u8]>,
) -> io::Result<(Endpoint, Connection, Option<EarlyStream>)> {
    let connecting = endpoint
        .connect_with(config.clone(), remote, name)
        .map_err(io::Error::other)?;
    let connecting = if let Some(opening) = opening {
        match connecting.into_0rtt() {
            Ok((connection, accepted)) => {
                let open = async {
                    let (mut send, recv) = connection.open_bi().await.map_err(io::Error::other)?;
                    send.write_all(opening).await.map_err(io::Error::other)?;
                    Ok::<_, io::Error>((send, recv))
                };
                let (stream, accepted) = tokio::join!(open, accepted);
                if let Some(error) = connection.close_reason() {
                    return Err(io::Error::other(error));
                }
                return Ok((
                    endpoint,
                    connection,
                    if accepted { Some(stream?) } else { None },
                ));
            }
            Err(connecting) => connecting,
        }
    } else {
        connecting
    };
    let connection = connecting
        .await
        .map_err(|error| io::Error::other(format!("QUIC handshake with {remote}: {error}")))?;
    Ok((endpoint, connection, None))
}

/// Owns QUIC handshake and connection tasks for one bound endpoint.
pub(crate) async fn serve_until<F>(
    endpoint: Endpoint,
    protocol: &'static str,
    connection_limit: Option<usize>,
    handshake_timeout: Duration,
    serve: impl Fn(Connection, SocketAddr) -> F + Send + Sync + 'static,
    shutdown: impl Future<Output = ()>,
) where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    tokio::pin!(shutdown);
    let serve = Arc::new(serve);
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(protocol, %error, "QUIC connection task failed");
                }
            }
            incoming = endpoint.accept(), if connection_limit.is_none_or(|limit| connections.len() < limit) => {
                let Some(incoming) = incoming else { break };
                let serve = serve.clone();
                connections.spawn(async move {
                    let peer = incoming.remote_address();
                    let result = async {
                        let conn = timeout(handshake_timeout, incoming).await?.map_err(io::Error::other)?;
                        serve(conn, peer).await
                    }.await;
                    if let Err(error) = result {
                        tracing::debug!(protocol, %peer, %error, "QUIC connection ended");
                    }
                });
            }
        }
    }
    endpoint.close(0u32.into(), b"");
    connections.shutdown().await;
    endpoint.wait_idle().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::Destination;

    #[tokio::test]
    async fn resumes_with_an_early_stream_and_falls_back_without_a_ticket() {
        timeout(Duration::from_secs(5), async {
            let fixture = |file: &str| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../cheese-box/tests/support/tls")
                    .join(file)
            };
            let mut tls =
                cheese_tls::server_config(&fixture("hop-a.pem"), &fixture("hop-a.key")).unwrap();
            tls.max_early_data_size = u32::MAX;
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
            let listener = Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                ([127, 0, 0, 1], 0).into(),
            )
            .unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let first = listener.accept().await.unwrap().await.unwrap();
                let (mut reply, mut stream) = first.accept_bi().await.unwrap();
                let mut head = [0; 3];
                stream.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"one");
                reply.write_all(b"ack").await.unwrap();
                reply.finish().unwrap();

                let second = listener.accept().await.unwrap().await.unwrap();
                let (_reply, mut stream) = second.accept_bi().await.unwrap();
                stream.read_exact(&mut head).await.unwrap();
                assert_eq!(&head, b"two");
            });
            let mut tls = cheese_tls::client_config(Some(&fixture("ca.pem"))).unwrap();
            tls.enable_early_data = true;
            let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
            let config = ClientConfig::new(Arc::new(crypto));
            let path = || DatagramPath::Direct(vec![addr]);

            let (_endpoint, first, early) =
                connect_with_opening(path(), &config, "hop-a.test", Some(b"one"), None)
                    .await
                    .unwrap();
            assert!(early.is_none());
            let (mut send, mut recv) = first.open_bi().await.unwrap();
            send.write_all(b"one").await.unwrap();
            assert_eq!(&recv.read_to_end(16).await.unwrap(), b"ack");

            let (_endpoint, _second, early) =
                connect_with_opening(path(), &config, "hop-a.test", Some(b"two"), None)
                    .await
                    .unwrap();
            let (_send, recv) =
                early.expect("server accepted 0-RTT after issuing a session ticket");
            assert!(recv.is_0rtt());
            server.await.unwrap();
        })
        .await
        .expect("QUIC early-stream test timed out");
    }

    #[tokio::test]
    async fn silent_proxy_candidate_does_not_block_a_reachable_peer() {
        let silent = Destination::Ip(([127, 0, 0, 1], 443).into());
        let reachable = Destination::Ip(([127, 0, 0, 2], 443).into());
        let attempts = race(vec![silent.clone(), reachable.clone()], |target| {
            let stalled = target == silent;
            async move {
                if stalled {
                    std::future::pending().await
                } else {
                    Ok(target)
                }
            }
        });
        let peer = tokio::time::timeout(std::time::Duration::from_secs(1), attempts)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, reachable);
    }
}
