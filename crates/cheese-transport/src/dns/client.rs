use std::{io, sync::Arc};

use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, Uri, body::Incoming, client::conn, header};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use tokio::{sync::Mutex, task::JoinHandle};

use crate::{
    stream::{DialOptions, StreamDialer},
    tcp::{Destination, Session},
    udp::DatagramDialer,
};

use super::{MAX_MESSAGE, MEDIA_TYPE, Protocol, invalid, read_frame, write_frame};

/// TLS identity and HTTP request settings for a secure DNS upstream.
pub struct SecureOptions {
    /// TLS trust and protocol version policy.
    pub tls: cheese_tls::ClientConfig,
    /// Name used to authenticate the endpoint.
    pub server_name: String,
    /// Optional deadline for a TLS or QUIC handshake.
    pub handshake_timeout: Option<std::time::Duration>,
    /// HTTPS URI carrying the original authority and path.
    pub uri: Uri,
    /// HTTP method used for DoH queries.
    pub method: Method,
    /// Additional HTTP request headers.
    pub headers: hyper::HeaderMap,
}

/// Keeps connections for one secure DNS upstream.
pub struct SecureClient {
    protocol: Protocol,
    options: SecureOptions,
    tls: Option<cheese_tls::Client>,
    quic: Option<quinn::ClientConfig>,
    stream: Mutex<Option<(Destination, Session)>>,
    http: Mutex<Option<(Destination, Http)>>,
    quic_session: Mutex<Option<(Destination, Arc<Quic>)>>,
}

struct Http {
    sender: HttpSender,
    driver: JoinHandle<()>,
}

enum HttpSender {
    H1(conn::http1::SendRequest<Full<Bytes>>),
    H2(conn::http2::SendRequest<Full<Bytes>>),
}

impl Drop for Http {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct Quic {
    endpoint: Endpoint,
    connection: Connection,
    http: Option<(
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        JoinHandle<()>,
    )>,
}

impl Drop for Quic {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
        if let Some((_, driver)) = &self.http {
            driver.abort();
        }
    }
}

impl SecureClient {
    /// Validates settings and creates an initially disconnected upstream.
    pub fn new(protocol: Protocol, mut options: SecureOptions) -> io::Result<Self> {
        options.tls.alpn_protocols = match protocol {
            Protocol::Tls => vec![b"dot".to_vec()],
            Protocol::Https => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            Protocol::H3 => vec![b"h3".to_vec()],
            Protocol::Quic => vec![b"doq".to_vec()],
            _ => return Err(invalid("encrypted DNS transport required")),
        };
        let (tls, quic) = if protocol.datagram() {
            let crypto = QuicClientConfig::try_from(options.tls.clone()).map_err(invalid)?;
            (None, Some(quinn::ClientConfig::new(Arc::new(crypto))))
        } else {
            (
                Some(
                    cheese_tls::Client::new(options.tls.clone(), &options.server_name)?
                        .with_handshake_timeout(options.handshake_timeout),
                ),
                None,
            )
        };
        Ok(Self {
            protocol,
            options,
            tls,
            quic,
            stream: Mutex::default(),
            http: Mutex::default(),
            quic_session: Mutex::default(),
        })
    }

    /// Exchanges one DNS wire message using the selected network path.
    pub async fn exchange(
        &self,
        target: &Destination,
        packet: &[u8],
        stream: &dyn StreamDialer,
        datagram: &dyn DatagramDialer,
    ) -> io::Result<Vec<u8>> {
        match self.protocol {
            Protocol::Tls => self.tls_exchange(target, packet, stream).await,
            Protocol::Https => self.http_exchange(target, packet, stream).await,
            Protocol::H3 => self.h3_exchange(target, packet, datagram).await,
            Protocol::Quic => self.doq_exchange(target, packet, datagram).await,
            _ => unreachable!(),
        }
    }

    async fn tls_exchange(
        &self,
        target: &Destination,
        packet: &[u8],
        dialer: &dyn StreamDialer,
    ) -> io::Result<Vec<u8>> {
        let mut pool = self.stream.lock().await;
        if let Some((remote, mut session)) = pool.take()
            && &remote == target
            && let Ok(answer) = dot_query(&mut session, packet).await
        {
            *pool = Some((remote, session));
            return Ok(answer);
        }
        let stream = dialer.open_stream(target, DialOptions::FETCH).await?;
        let (mut session, _) =
            crate::http::tls::secure_session(stream, self.tls.as_ref().unwrap()).await?;
        let answer = dot_query(&mut session, packet).await?;
        *pool = Some((target.clone(), session));
        Ok(answer)
    }

    async fn http_exchange(
        &self,
        target: &Destination,
        packet: &[u8],
        dialer: &dyn StreamDialer,
    ) -> io::Result<Vec<u8>> {
        let mut pool = self.http.lock().await;
        let request = self.request(packet)?.map(Full::new);
        if let Some((remote, mut client)) = pool.take()
            && &remote == target
            && let Ok(response) = client.send(request.clone()).await
        {
            let body = http_body(response).await;
            *pool = Some((remote, client));
            return body;
        }
        let stream = dialer.open_stream(target, DialOptions::FETCH).await?;
        let (stream, version) =
            crate::http::tls::secure_session(stream, self.tls.as_ref().unwrap()).await?;
        let mut client = Http::connect(stream, version).await?;
        let response = client.send(request).await?;
        let body = http_body(response).await;
        *pool = Some((target.clone(), client));
        body
    }

    async fn get_quic(
        &self,
        target: &Destination,
        dialer: &dyn DatagramDialer,
    ) -> io::Result<Arc<Quic>> {
        let mut pool = self.quic_session.lock().await;
        if let Some((remote, link)) = pool.as_ref()
            && remote == target
            && link.connection.close_reason().is_none()
        {
            return Ok(link.clone());
        }
        let path = dialer.open_datagram(target, DialOptions::FETCH).await?;
        let (endpoint, connection) = crate::quic::connect(
            path,
            self.quic.as_ref().unwrap(),
            &self.options.server_name,
            self.options.handshake_timeout,
        )
        .await?;
        let http = if self.protocol == Protocol::H3 {
            let (mut driver, sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone()))
                    .await
                    .map_err(io::Error::other)?;
            let driver = tokio::spawn(async move {
                driver.wait_idle().await;
            });
            Some((sender, driver))
        } else {
            None
        };
        let session = Arc::new(Quic {
            endpoint,
            connection,
            http,
        });
        *pool = Some((target.clone(), session.clone()));
        Ok(session)
    }

    async fn doq_exchange(
        &self,
        target: &Destination,
        packet: &[u8],
        dialer: &dyn DatagramDialer,
    ) -> io::Result<Vec<u8>> {
        let link = self.get_quic(target, dialer).await?;
        let (mut send, mut recv) = link.connection.open_bi().await.map_err(io::Error::other)?;
        write_frame(&mut send, packet).await?;
        send.finish().map_err(io::Error::other)?;
        let response = read_frame(&mut recv).await?;
        if recv
            .read(&mut [0u8; 1])
            .await
            .map_err(io::Error::other)?
            .is_some()
        {
            return Err(invalid("extra bytes in DoQ response"));
        }
        Ok(response)
    }

    async fn h3_exchange(
        &self,
        target: &Destination,
        packet: &[u8],
        dialer: &dyn DatagramDialer,
    ) -> io::Result<Vec<u8>> {
        let link = self.get_quic(target, dialer).await?;
        let mut sender = link.http.as_ref().unwrap().0.clone();
        let (parts, body) = self.request(packet)?.into_parts();
        let mut stream = sender
            .send_request(Request::from_parts(parts, ()))
            .await
            .map_err(io::Error::other)?;
        if !body.is_empty() {
            stream.send_data(body).await.map_err(io::Error::other)?;
        }
        stream.finish().await.map_err(io::Error::other)?;
        let response = stream.recv_response().await.map_err(io::Error::other)?;
        status(response.status(), response.headers())?;
        let mut result = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.map_err(io::Error::other)? {
            if result.len() + chunk.remaining() > MAX_MESSAGE {
                return Err(invalid("oversized DoH response"));
            }
            let length = chunk.remaining();
            result.extend_from_slice(&chunk.copy_to_bytes(length));
        }
        Ok(result)
    }

    fn request(&self, packet: &[u8]) -> io::Result<Request<Bytes>> {
        use base64::Engine;
        let mut uri = self.options.uri.clone();
        let body = if self.options.method == Method::GET {
            let mut parts = uri.into_parts();
            let path = parts
                .path_and_query
                .as_ref()
                .map_or("/dns-query", |value| value.as_str());
            let delimiter = if path.contains('?') { '&' } else { '?' };
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(packet);
            parts.path_and_query = Some(
                format!("{path}{delimiter}dns={encoded}")
                    .parse()
                    .map_err(invalid)?,
            );
            uri = Uri::from_parts(parts).map_err(invalid)?;
            Bytes::new()
        } else {
            Bytes::copy_from_slice(packet)
        };
        let mut request = Request::builder()
            .method(self.options.method.clone())
            .uri(uri)
            .body(body)
            .map_err(invalid)?;
        *request.headers_mut() = self.options.headers.clone();
        request
            .headers_mut()
            .insert(header::ACCEPT, MEDIA_TYPE.parse().unwrap());
        if self.options.method == Method::POST {
            request
                .headers_mut()
                .insert(header::CONTENT_TYPE, MEDIA_TYPE.parse().unwrap());
        }
        Ok(request)
    }
}

impl Http {
    async fn connect(stream: Session, version: hyper::Version) -> io::Result<Self> {
        let stream = TokioIo::new(stream);
        if version == hyper::Version::HTTP_2 {
            let (client, connection) = conn::http2::handshake(TokioExecutor::new(), stream)
                .await
                .map_err(io::Error::other)?;
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Self {
                sender: HttpSender::H2(client),
                driver,
            })
        } else {
            let (client, connection) = conn::http1::handshake(stream)
                .await
                .map_err(io::Error::other)?;
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Self {
                sender: HttpSender::H1(client),
                driver,
            })
        }
    }

    async fn send(&mut self, mut request: Request<Full<Bytes>>) -> io::Result<Response<Incoming>> {
        match &mut self.sender {
            HttpSender::H1(client) => {
                let authority = request
                    .uri()
                    .authority()
                    .map(|value| value.as_str().to_owned());
                if let Some(authority) = authority {
                    request
                        .headers_mut()
                        .entry(header::HOST)
                        .or_insert(authority.parse().map_err(invalid)?);
                }
                let origin = request
                    .uri()
                    .path_and_query()
                    .map_or("/", |value| value.as_str());
                *request.uri_mut() = origin.parse().map_err(invalid)?;
                client.ready().await.map_err(io::Error::other)?;
                client.send_request(request).await.map_err(io::Error::other)
            }
            HttpSender::H2(client) => client.send_request(request).await.map_err(io::Error::other),
        }
    }
}

async fn dot_query(stream: &mut Session, packet: &[u8]) -> io::Result<Vec<u8>> {
    write_frame(stream, packet).await?;
    read_frame(stream).await
}

async fn http_body(response: Response<Incoming>) -> io::Result<Vec<u8>> {
    status(response.status(), response.headers())?;
    Ok(Limited::new(response.into_body(), MAX_MESSAGE)
        .collect()
        .await
        .map_err(io::Error::other)?
        .to_bytes()
        .to_vec())
}

fn status(code: hyper::StatusCode, headers: &hyper::HeaderMap) -> io::Result<()> {
    if !code.is_success() {
        return Err(io::Error::other(format!("DoH upstream returned {code}")));
    }
    if !headers.get(header::CONTENT_TYPE).is_some_and(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(MEDIA_TYPE))
        })
    }) {
        return Err(invalid("unexpected DoH content type"));
    }
    Ok(())
}
