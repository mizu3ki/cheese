use std::{
    collections::BTreeMap,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
};

use cheese_router::Selection;
use cheese_rules::Network;
use cheese_transport::tcp::{Destination, Session};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(super) struct Registry {
    totals: Bytes,
    active: Mutex<BTreeMap<uuid::Uuid, Arc<Entry>>>,
}

#[derive(Default)]
struct Bytes {
    up: AtomicU64,
    down: AtomicU64,
}

impl Bytes {
    fn totals(&self) -> (u64, u64) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
        )
    }
}

struct Entry {
    info: Info,
    bytes: Bytes,
    cancel: CancellationToken,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    network: &'static str,
    #[serde(rename = "type")]
    inbound: String,
    #[serde(rename = "sourceIP")]
    source_ip: std::net::IpAddr,
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    source_port: String,
    destination_port: String,
    host: String,
    dns_mode: &'static str,
    process_path: String,
}

struct Info {
    metadata: Metadata,
    start: time::OffsetDateTime,
    chains: Vec<String>,
    rule: String,
}

impl Registry {
    pub(super) fn snapshot(&self) -> Value {
        let (up, down) = self.totals();
        let active: Vec<_> = self
            .active
            .lock()
            .unwrap()
            .iter()
            .map(|(id, entry)| (*id, entry.clone()))
            .collect();
        let entries: Vec<_> = active.iter().map(|(id, entry)| {
            let (upload, download) = entry.bytes.totals();
            json!({
                "id": id.to_string(), "metadata": entry.info.metadata,
                "upload": upload, "download": download,
                "start": entry.info.start.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                "chains": entry.info.chains, "rule": entry.info.rule, "rulePayload": "",
            })
        }).collect();
        json!({ "uploadTotal": up, "downloadTotal": down, "connections": entries })
    }

    pub(super) fn totals(&self) -> (u64, u64) {
        self.totals.totals()
    }

    pub(super) fn close(&self, id: Option<&str>) {
        let active = self.active.lock().unwrap();
        if let Some(id) = id {
            if let Ok(id) = uuid::Uuid::parse_str(id)
                && let Some(entry) = active.get(&id)
            {
                entry.cancel.cancel();
            }
        } else {
            for entry in active.values() {
                entry.cancel.cancel();
            }
        }
    }
}

pub(super) struct Flow<'a> {
    pub(super) inbound: &'a str,
    pub(super) inbound_kind: &'a str,
    pub(super) network: Network,
    pub(super) peer: SocketAddr,
    pub(super) requested: &'a Destination,
    pub(super) target: &'a Destination,
    pub(super) selection: &'a Selection,
}

impl Flow<'_> {
    pub(super) fn register(self, registry: &Arc<Registry>, chains: Vec<String>) -> Registration {
        let (destination_ip, port, name) = match self.target {
            Destination::Ip(addr) => (addr.ip().to_string(), addr.port(), ""),
            Destination::Domain(host, port) => (String::new(), *port, host.as_str()),
        };
        let host = match self.requested {
            Destination::Domain(host, _) if name.is_empty() => host,
            _ => name,
        };
        let network = match self.network {
            Network::Udp => "udp",
            _ => "tcp",
        };
        let info = Info {
            metadata: Metadata {
                network,
                inbound: format!("{}/{}", self.inbound_kind, self.inbound),
                source_ip: self.peer.ip(),
                destination_ip,
                source_port: self.peer.port().to_string(),
                destination_port: port.to_string(),
                host: host.to_owned(),
                dns_mode: "normal",
                process_path: self.selection.process_path.clone().unwrap_or_default(),
            },
            start: time::OffsetDateTime::now_utc(),
            chains,
            rule: self
                .selection
                .rule
                .clone()
                .unwrap_or_else(|| "final".into()),
        };
        let id = uuid::Uuid::new_v4();
        let entry = Arc::new(Entry {
            info,
            bytes: Bytes::default(),
            cancel: CancellationToken::new(),
        });
        registry.active.lock().unwrap().insert(id, entry.clone());
        Registration {
            registry: registry.clone(),
            id,
            entry,
        }
    }
}

pub(super) struct Registration {
    registry: Arc<Registry>,
    id: uuid::Uuid,
    entry: Arc<Entry>,
}

impl Registration {
    pub(super) fn upload(&self, bytes: usize) {
        self.entry
            .bytes
            .up
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.registry
            .totals
            .up
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(super) fn download(&self, bytes: usize) {
        self.entry
            .bytes
            .down
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.registry
            .totals
            .down
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry.active.lock().unwrap().remove(&self.id);
    }
}

type Cancelled = Pin<Box<dyn Future<Output = ()> + Send>>;

pub(super) struct Cancellation(Vec<Cancelled>);

impl Cancellation {
    pub(super) fn new(tokens: Vec<CancellationToken>, connection: Option<&Registration>) -> Self {
        let tokens = tokens
            .into_iter()
            .chain(connection.map(|entry| entry.entry.cancel.clone()));
        Self(
            tokens
                .map(|token| Box::pin(token.cancelled_owned()) as Cancelled)
                .collect(),
        )
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self
            .0
            .iter_mut()
            .any(|token| token.as_mut().poll(cx).is_ready())
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    pub(super) async fn wait(&mut self) {
        poll_fn(|cx| self.poll(cx)).await;
    }
}

pub(super) fn track_stream(
    stream: Session,
    registration: Option<Registration>,
    tokens: Vec<CancellationToken>,
) -> Session {
    if registration.is_none() && tokens.is_empty() {
        return stream;
    }
    let local = stream.bound_addr();
    let cancellation = Cancellation::new(tokens, registration.as_ref());
    Session::from_stream(
        TrackedStream {
            inner: Some(stream),
            registration,
            cancellation,
        },
        local,
    )
}

struct TrackedStream {
    inner: Option<Session>,
    registration: Option<Registration>,
    cancellation: Cancellation,
}

impl TrackedStream {
    fn session(&mut self, cx: &mut Context<'_>) -> io::Result<&mut Session> {
        if self.cancellation.poll(cx).is_ready() {
            self.inner.take();
            self.registration.take();
        }
        self.inner.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection closed by controller",
            )
        })
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = out.filled().len();
        ready!(Pin::new(self.session(cx)?).poll_read(cx, out))?;
        if let Some(connection) = &self.registration {
            connection.download(out.filled().len() - before);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(self.session(cx)?).poll_write(cx, data))?;
        if let Some(connection) = &self.registration {
            connection.upload(written);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.session(cx)?).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.session(cx)?).poll_shutdown(cx)
    }
}
