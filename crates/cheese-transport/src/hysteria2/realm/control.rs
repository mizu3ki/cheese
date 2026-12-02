use std::{io, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    HeaderMap, Method, Request, Response,
    body::Incoming,
    client::conn::{http1, http2},
    header,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{task::AbortHandle, time::timeout};

use crate::{
    stream::{DialOptions, StreamDialer},
    tcp::{Destination, Session},
};

use super::{Options, invalid};

#[derive(Clone)]
pub(super) struct Control {
    prefix: String,
    authority: String,
    address: Destination,
    lower: Arc<dyn StreamDialer>,
    tls: Option<Arc<cheese_tls::Client>>,
}

impl Control {
    pub fn new(options: &Options, lower: Arc<dyn StreamDialer>) -> io::Result<Self> {
        let url = &options.url;
        let host = url
            .host_str()
            .ok_or_else(|| invalid("Realm URL has no host"))?;
        let name = host.trim_start_matches('[').trim_end_matches(']');
        let port = url
            .port_or_known_default()
            .ok_or_else(|| invalid("Realm URL has no port"))?;
        let authority = match url.port() {
            Some(_) => format!("{host}:{port}"),
            None => host.into(),
        };
        let address = match name.parse::<std::net::IpAddr>() {
            Ok(ip) => Destination::Ip((ip, port).into()),
            Err(_) => Destination::Domain(name.into(), port),
        };
        let tls = if url.scheme() == "https" {
            let mut config = cheese_tls::client_config(options.certificate_path.as_deref())?;
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Some(Arc::new(cheese_tls::Client::new(config, name)?))
        } else {
            None
        };
        let id = options.id.as_str();
        if !id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            || id.len() > 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            return Err(invalid("invalid Realm name"));
        }
        let prefix = format!("{}/v1/{id}", url.path().trim_end_matches('/'));
        Ok(Self {
            prefix,
            authority,
            address,
            lower,
            tls,
        })
    }

    pub async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: impl Serialize,
    ) -> io::Result<T> {
        self.json_with(method, path, token, body, |bytes| {
            serde_json::from_slice(bytes).map_err(io::Error::other)
        })
        .await
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: impl Serialize,
    ) -> io::Result<()> {
        self.json_with(method, path, token, body, |_| Ok(())).await
    }

    async fn json_with<T>(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: impl Serialize,
        parse: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        timeout(Duration::from_secs(8), async {
            let bytes = serde_json::to_vec(&body).map_err(io::Error::other)?;
            let request = if method == Method::DELETE {
                Bytes::new()
            } else {
                bytes.into()
            };
            let (response, _task) = self.exchange(method, path, token, request).await?;
            let body = Limited::new(response.into_body(), 64 * 1024)
                .collect()
                .await
                .map_err(io::Error::other)?;
            parse(&body.to_bytes())
        })
        .await?
    }

    pub async fn events(&self, token: &str) -> io::Result<Events> {
        let (response, task) = timeout(
            Duration::from_secs(8),
            self.exchange(Method::GET, "/events", token, Bytes::new()),
        )
        .await??;
        Ok(Events {
            body: response.into_body(),
            pending: BytesMut::new(),
            _task: task,
        })
    }

    async fn exchange(
        &self,
        method: Method,
        suffix: &str,
        token: &str,
        body: Bytes,
    ) -> io::Result<(Response<Incoming>, Task)> {
        let (session, http2) = self.connect().await?;
        let path = format!("{}{suffix}", self.prefix);
        let target = if http2 {
            format!("https://{}{path}", self.authority)
        } else {
            path
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            self.authority.parse().map_err(io::Error::other)?,
        );
        if !token.is_empty() {
            let mut auth: header::HeaderValue = format!("Bearer {token}")
                .parse()
                .map_err(io::Error::other)?;
            auth.set_sensitive(true);
            headers.insert(header::AUTHORIZATION, auth);
        }
        if method == Method::GET {
            headers.insert(header::ACCEPT, "text/event-stream".parse().unwrap());
        } else if !body.is_empty() {
            headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        }
        let mut request = Request::builder()
            .method(method)
            .uri(target)
            .body(Full::new(body))
            .map_err(io::Error::other)?;
        *request.headers_mut() = headers;
        let (response, task) = request_on(session, request, http2).await?;
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "Realm endpoint returned {}",
                response.status()
            )));
        }
        Ok((response, task))
    }
    async fn connect(&self) -> io::Result<(Session, bool)> {
        let session = self
            .lower
            .open_stream(&self.address, DialOptions::FETCH)
            .await?;
        let Some(tls) = &self.tls else {
            return Ok((session, false));
        };
        let bound = session.bound_addr();
        let stream = tls.connect(session).await?;
        let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Session::from_stream(stream, bound), http2))
    }
}

async fn request_on(
    session: Session,
    request: Request<Full<Bytes>>,
    http2: bool,
) -> io::Result<(Response<Incoming>, Task)> {
    let session = TokioIo::new(session);
    let (response, task) = if http2 {
        let (mut sender, driver) = http2::handshake(TokioExecutor::new(), session)
            .await
            .map_err(io::Error::other)?;
        let task = Task(tokio::spawn(driver).abort_handle());
        (sender.send_request(request).await, task)
    } else {
        let (mut sender, driver) = http1::handshake(session).await.map_err(io::Error::other)?;
        let task = Task(tokio::spawn(driver).abort_handle());
        (sender.send_request(request).await, task)
    };
    Ok((response.map_err(io::Error::other)?, task))
}

struct Task(AbortHandle);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct Events {
    body: Incoming,
    pending: BytesMut,
    _task: Task,
}

impl Events {
    pub async fn next<T: DeserializeOwned>(&mut self) -> io::Result<T> {
        loop {
            if let Some((index, delimiter)) = event_end(&self.pending) {
                let event = self.pending.split_to(index + delimiter);
                let text = std::str::from_utf8(&event).map_err(io::Error::other)?;
                if text.lines().any(|line| {
                    line.strip_prefix("event:")
                        .is_some_and(|value| value.trim() == "punch")
                }) {
                    let data = text
                        .lines()
                        .filter_map(|line| line.strip_prefix("data:").map(str::trim))
                        .collect::<Vec<_>>()
                        .join("\n");
                    return serde_json::from_str(&data).map_err(io::Error::other);
                }
                continue;
            }
            let Some(frame) = self.body.frame().await else {
                return Err(io::ErrorKind::UnexpectedEof.into());
            };
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                if self.pending.len() + data.len() > 64 * 1024 {
                    return Err(invalid("Realm event is too large"));
                }
                self.pending.extend_from_slice(&data);
            }
        }
    }
}

fn event_end(bytes: &[u8]) -> Option<(usize, usize)> {
    bytes
        .windows(2)
        .position(|bytes| bytes == b"\n\n")
        .map(|index| (index, 2))
        .or_else(|| {
            bytes
                .windows(4)
                .position(|bytes| bytes == b"\r\n\r\n")
                .map(|index| (index, 4))
        })
}
