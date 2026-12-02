use std::{convert::Infallible, future::Future, time::Duration};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, stream};
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    Method, Request, StatusCode,
    body::{Frame, Incoming},
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::json;
use tokio::sync::broadcast;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};

use super::{
    Backend, Error, Log, Runtime,
    response::{self, Reply},
};

const INTERVAL: Duration = Duration::from_secs(1);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn is_websocket(request: &Request<Incoming>) -> bool {
    request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

impl<B: Backend> Runtime<B> {
    pub(super) fn stream<S, F>(
        &self,
        request: &mut Request<Incoming>,
        state: S,
        next: impl FnMut(S) -> F + Send + 'static,
    ) -> Result<Reply, Error>
    where
        S: Send + 'static,
        F: Future<Output = Option<(Bytes, S)>> + Send + 'static,
    {
        let events = stream::unfold(state, next);
        if !is_websocket(request) {
            let events = events.map(|event| Ok::<_, Infallible>(Frame::data(event)));
            let mut reply = hyper::Response::new(StreamBody::new(events).boxed_unsync());
            reply.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            return Ok(reply);
        }
        let accept = accept_key(request)?;
        let upgrade = hyper::upgrade::on(request);
        let stop = self.stop.clone();
        self.tasks.spawn(async move {
            let Ok(wire) = upgrade.await else { return };
            let mut websocket = WebSocketStream::from_raw_socket(TokioIo::new(wire), Role::Server, None).await;
            tokio::pin!(events);
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    event = events.next() => {
                        let Some(event) = event else { break };
                        let text = String::from_utf8(event.to_vec()).expect("JSON is UTF-8");
                        let result = tokio::time::timeout(WRITE_TIMEOUT, websocket.send(Message::Text(text.into()))).await;
                        if !matches!(result, Ok(Ok(()))) { break; }
                    },
                    incoming = websocket.next() => match incoming {
                        Some(Ok(Message::Ping(_))) => {
                            if !matches!(tokio::time::timeout(WRITE_TIMEOUT, websocket.flush()).await, Ok(Ok(()))) { break; }
                        }
                        Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                        _ => {},
                    }
                }
            }
        });
        let mut reply = response::empty(StatusCode::SWITCHING_PROTOCOLS);
        reply
            .headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        reply
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
        reply.headers_mut().insert(
            header::SEC_WEBSOCKET_ACCEPT,
            HeaderValue::from_str(&accept).expect("valid WebSocket accept key"),
        );
        Ok(reply)
    }

    pub(super) fn traffic(&self, request: &mut Request<Incoming>) -> Result<Reply, Error> {
        let backend = self.backend.clone();
        let start = backend.totals();
        self.stream(request, (backend, start, ticker(INTERVAL)), |(backend, (up, down), mut tick)| async move {
            tick.tick().await;
            let (next_up, next_down) = backend.totals();
            Some((line(json!({"up":next_up.saturating_sub(up), "down":next_down.saturating_sub(down)})), (backend, (next_up, next_down), tick)))
        })
    }

    pub(super) fn snapshot(&self) -> serde_json::Value {
        snapshot(self.backend.as_ref())
    }

    pub(super) fn connection_stream(
        &self,
        request: &mut Request<Incoming>,
        interval: Duration,
    ) -> Result<Reply, Error> {
        self.stream(
            request,
            (self.backend.clone(), tokio::time::interval(interval)),
            |(backend, mut tick)| async move {
                tick.tick().await;
                Some((line(snapshot(backend.as_ref())), (backend, tick)))
            },
        )
    }

    pub(super) fn memory(&self, request: &mut Request<Incoming>) -> Result<Reply, Error> {
        self.stream(
            request,
            (true, ticker(INTERVAL)),
            |(first, mut tick)| async move {
                tick.tick().await;
                let inuse = if first { 0 } else { memory_bytes() };
                Some((line(json!({"inuse":inuse, "oslimit":0})), (false, tick)))
            },
        )
    }

    pub(super) fn logs(
        &self,
        request: &mut Request<Incoming>,
        level: &str,
    ) -> Result<Reply, Error> {
        let threshold = severity(level).ok_or_else(|| Error::invalid("Body invalid"))?;
        let Some(logs) = self.backend.logs() else {
            return Ok(response::empty(StatusCode::NO_CONTENT));
        };
        self.stream(
            request,
            (logs, threshold),
            |(mut logs, threshold): (broadcast::Receiver<Log>, u8)| async move {
                loop {
                    match logs.recv().await {
                        Ok(log) if severity(log.level).is_some_and(|level| level >= threshold) => {
                            return Some((line(log), (logs, threshold)));
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => (),
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            },
        )
    }
}

fn snapshot(backend: &impl Backend) -> serde_json::Value {
    let mut data = backend.connections();
    if let Some(fields) = data.as_object_mut() {
        fields.insert("memory".into(), json!(memory_bytes()));
    }
    data
}

fn accept_key(request: &Request<Incoming>) -> Result<String, Error> {
    let invalid = || Error::invalid("invalid WebSocket upgrade");
    let headers = request.headers();
    let connection = headers
        .get(header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if request.method() != Method::GET
        || !connection
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade"))
        || headers
            .get(header::SEC_WEBSOCKET_VERSION)
            .is_none_or(|version| version != "13")
    {
        return Err(invalid());
    }
    let key = headers.get(header::SEC_WEBSOCKET_KEY).ok_or_else(invalid)?;
    if !STANDARD
        .decode(key.as_bytes())
        .is_ok_and(|decoded| decoded.len() == 16)
    {
        return Err(invalid());
    }
    Ok(derive_accept_key(key.as_bytes()))
}

fn ticker(interval: Duration) -> tokio::time::Interval {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick
}

fn severity(level: &str) -> Option<u8> {
    Some(match level {
        "trace" => 0,
        "debug" => 1,
        "info" => 2,
        "warn" | "warning" => 3,
        "error" => 4,
        "fatal" => 5,
        "panic" => 6,
        _ => return None,
    })
}

fn line(value: impl Serialize) -> Bytes {
    let mut bytes = serde_json::to_vec(&value).expect("serializable API stream event");
    bytes.push(b'\n');
    bytes.into()
}

#[cfg(target_os = "linux")]
pub(super) fn memory_bytes() -> u64 {
    let pages = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|stats| stats.split_whitespace().nth(1)?.parse::<u64>().ok())
        .unwrap_or(0);
    // SAFETY: sysconf reads the process's page size and takes no pointers.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages.saturating_mul(u64::try_from(page_size).unwrap_or(0))
}

#[cfg(target_os = "macos")]
pub(super) fn memory_bytes() -> u64 {
    let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::uninit();
    let mut count = (std::mem::size_of::<libc::mach_task_basic_info>()
        / std::mem::size_of::<libc::natural_t>()) as u32;
    // SAFETY: task_info writes up to count integers into the correctly sized buffer for this flavor.
    unsafe {
        #[allow(deprecated)]
        let task = libc::mach_task_self();
        let status = libc::task_info(
            task,
            libc::MACH_TASK_BASIC_INFO,
            info.as_mut_ptr().cast(),
            &mut count,
        );
        if status == libc::KERN_SUCCESS {
            info.assume_init().resident_size
        } else {
            0
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn memory_bytes() -> u64 {
    0
}
