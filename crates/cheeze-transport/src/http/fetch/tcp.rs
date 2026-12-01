use std::{
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::TryStreamExt;
use http_body_util::{BodyDataStream, Empty};
use hyper::{
    Uri, Version,
    body::{Body, Bytes},
};
use hyper_util::{
    client::legacy::{
        Client as HyperClient,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::timeout,
};
use tower_service::Service;
use url::Url;

use super::{
    HANDSHAKE_TIMEOUT, RESPONSE_HEADER_TIMEOUT, destination, invalid, redirect, request, tls_name,
    write_body,
};
use crate::{
    http::tls::{fetch_tls, secure_session},
    tcp::{Dialer, Session},
};

pub(super) struct Client<D>(HyperClient<Connector<D>, Empty<Bytes>>);

const REDIRECT_BODY_LIMIT: usize = 2048;

impl<D: Dialer + Clone + 'static> Client<D> {
    pub(super) fn new(dialer: D) -> Self {
        Self(
            HyperClient::builder(TokioExecutor::new())
                .pool_timer(TokioTimer::new())
                .pool_max_idle_per_host(2)
                .build(Connector(dialer)),
        )
    }

    pub(super) async fn request(
        &self,
        url: &Url,
        output: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<Option<Url>> {
        let request = request(url, Empty::new())?;
        let response = timeout(RESPONSE_HEADER_TIMEOUT, self.0.request(request))
            .await?
            .map_err(|error| {
                // The client error's display omits details about the failed outbound hop.
                let cause = std::error::Error::source(&error);
                match cause {
                    Some(cause) => io::Error::new(
                        cause
                            .downcast_ref::<io::Error>()
                            .map_or(io::ErrorKind::Other, io::Error::kind),
                        format!("{error}: {cause}"),
                    ),
                    None => io::Error::other(error),
                }
            })?;
        let (parts, body) = response.into_parts();
        if let Some(redirect) = redirect(url, parts.status, &parts.headers)? {
            if body.size_hint().lower() <= REDIRECT_BODY_LIMIT as u64 {
                discard_redirect_body(BodyDataStream::new(body)).await;
            }
            return Ok(Some(redirect));
        }
        let body = BodyDataStream::new(body).map_err(io::Error::other);
        write_body(parts.status, &parts.headers, body, output).await?;
        Ok(None)
    }
}

async fn discard_redirect_body(mut body: impl futures_util::TryStream<Ok = Bytes> + Unpin) {
    // A short redirect response can be drained so the TCP connection stays reusable.
    let drain = async {
        let mut total = 0;
        while let Ok(Some(bytes)) = body.try_next().await {
            total += bytes.len();
            if total > REDIRECT_BODY_LIMIT {
                break;
            }
        }
    };
    let _ = timeout(RESPONSE_HEADER_TIMEOUT, drain).await;
}

#[derive(Clone)]
struct Connector<D>(D);

impl<D: Dialer + Clone + 'static> Service<Uri> for Connector<D> {
    type Response = TokioIo<ConnectedSession>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialer = self.0.clone();
        Box::pin(async move {
            let url = Url::parse(&uri.to_string()).map_err(invalid)?;
            let target = destination(&url)?;
            let session = dialer.connect(&target).await?;
            let (session, version) = if url.scheme() == "https" {
                let tls = fetch_tls(tls_name(&url))?;
                timeout(HANDSHAKE_TIMEOUT, secure_session(session, &tls)).await??
            } else {
                (session, Version::HTTP_11)
            };
            Ok(TokioIo::new(ConnectedSession { session, version }))
        })
    }
}

struct ConnectedSession {
    session: Session,
    version: Version,
}

impl Connection for ConnectedSession {
    fn connected(&self) -> Connected {
        let connected = Connected::new();
        match self.version {
            Version::HTTP_2 => connected.negotiated_h2(),
            _ => connected,
        }
    }
}

impl AsyncRead for ConnectedSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session).poll_read(cx, buf)
    }
}

impl AsyncWrite for ConnectedSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.session).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.session).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.session.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.session).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        future::{Ready, ready},
        sync::{Arc, Mutex},
    };

    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, server, service::service_fn};

    use super::*;

    #[derive(Clone)]
    struct DuplexConnector(Arc<Mutex<Option<Session>>>);

    impl Service<Uri> for DuplexConnector {
        type Response = TokioIo<ConnectedSession>;
        type Error = io::Error;
        type Future = Ready<io::Result<Self::Response>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _: Uri) -> Self::Future {
            let session = self.0.lock().unwrap().take().unwrap();
            ready(Ok(TokioIo::new(ConnectedSession {
                session,
                version: Version::HTTP_2,
            })))
        }
    }

    #[tokio::test]
    async fn sends_http2_authority_and_reuses_the_negotiated_connection() {
        let (client, peer) = tokio::io::duplex(4096);
        let server = server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(
            TokioIo::new(peer),
            service_fn(|request: Request<Incoming>| async move {
                assert_eq!(request.version(), Version::HTTP_2);
                assert_eq!(request.uri(), "https://example.com:8443/a%2Fb?q=1");
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"body"))))
            }),
        );
        let server = tokio::spawn(server);
        let session = Session::from_stream(client, ([127, 0, 0, 1], 0).into());
        let connector = DuplexConnector(Arc::new(Mutex::new(Some(session))));
        let client: HyperClient<_, Empty<Bytes>> =
            HyperClient::builder(TokioExecutor::new()).build(connector);
        let url = Url::parse("https://example.com:8443/a%2Fb?q=1#ignored").unwrap();
        for _ in 0..2 {
            let response = client
                .request(request(&url, Empty::new()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "body"
            );
        }
        server.abort();
    }
}
