use std::{future::Future, io, net::SocketAddr, num::NonZeroUsize, sync::Arc};

use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

/// Accepts connections on a bound listener until shutdown or an accept error.
///
/// The optional limit applies to running connection handlers. The handler owns
/// any TLS handshake and protocol work. A handler error affects only its
/// connection. Before returning, the listener stops accepting and the running
/// handlers are cancelled and joined.
///
/// Returns an I/O error if the listener's address cannot be read or accepting
/// a connection fails.
pub async fn serve_until<F>(
    listener: TcpListener,
    connection_limit: Option<NonZeroUsize>,
    serve: impl Fn(TcpStream, SocketAddr) -> F + Send + Sync + 'static,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let listen = listener.local_addr()?;
    let serve = Arc::new(serve);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break Ok(()),
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(%listen, %error, "TCP connection task failed");
                }
            }
            accepted = listener.accept(), if connection_limit.is_none_or(|limit| connections.len() < limit.get()) => {
                let (stream, peer) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => break Err(error),
                };
                let serve = serve.clone();
                connections.spawn(async move {
                    if let Err(error) = serve(stream, peer).await {
                        tracing::debug!(%listen, %peer, %error, "TCP connection ended");
                    }
                });
            }
        }
    };
    drop(listener);
    connections.shutdown().await;
    result
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{mpsc, oneshot},
        time::timeout,
    };

    use super::*;

    #[tokio::test]
    async fn enforces_connection_limit_and_joins_handlers_on_shutdown() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen = listener.local_addr().unwrap();
            let (entered, mut admissions) = mpsc::unbounded_channel();
            let (stop, shutdown) = oneshot::channel();
            let task = tokio::spawn(serve_until(
                listener,
                NonZeroUsize::new(1),
                move |mut stream, peer| {
                    let entered = entered.clone();
                    async move {
                        entered.send(peer).unwrap();
                        stream.read_u8().await?;
                        Err(io::Error::other("fixture handler error"))
                    }
                },
                async {
                    let _ = shutdown.await;
                },
            ));

            let mut first = TcpStream::connect(listen).await.unwrap();
            assert_eq!(admissions.recv().await, Some(first.local_addr().unwrap()));
            let mut second = TcpStream::connect(listen).await.unwrap();
            assert!(
                timeout(Duration::from_millis(50), admissions.recv())
                    .await
                    .is_err()
            );

            first.write_u8(1).await.unwrap();
            assert_eq!(admissions.recv().await, Some(second.local_addr().unwrap()));

            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(second.read(&mut [0; 1]).await.unwrap(), 0);
            TcpListener::bind(listen).await.unwrap();
        })
        .await
        .expect("TCP listener lifecycle timed out");
    }
}
