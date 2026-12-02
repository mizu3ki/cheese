use std::{collections::BTreeMap, io, path::Path, sync::Arc, time::Duration};

use cheese_control::clash::{Backend, Error, Log};
use cheese_dns::{Message, Record, RecordType};
use serde_json::{Map, Value, json};
use tokio::sync::broadcast;

use super::{State, fetch};
use crate::config::{Config, LogLevel};

pub(super) struct Control {
    pub(super) connections: Arc<super::connections::Registry>,
    level: &'static str,
    pub(super) logs: std::sync::RwLock<Option<broadcast::Sender<Log>>>,
}

impl Control {
    pub(super) fn new(config: &Config) -> Option<Self> {
        config
            .clash()
            .filter(|options| !options.external_controller.is_empty())
            .map(|_| {
                let level = config.log_config().map_or(LogLevel::Info, |log| log.level);
                let level = match level {
                    LogLevel::Trace | LogLevel::Debug => "debug",
                    LogLevel::Info => "info",
                    LogLevel::Warn => "warn",
                    _ => "error",
                };
                Self {
                    connections: Arc::default(),
                    level,
                    logs: Default::default(),
                }
            })
    }
}

impl Backend for State {
    fn version(&self) -> &str {
        concat!("cheese-box ", env!("CARGO_PKG_VERSION"))
    }

    fn configs(&self) -> Value {
        let mode = self.outbounds.mode();
        json!({
            "port":0, "socks-port":0, "redir-port":0, "tproxy-port":0, "mixed-port":0,
            "allow-lan":false, "bind-address":"*", "mode": mode.map(|mode| mode.current().to_string()).unwrap_or_default(),
            "mode-list":mode.map(|mode| mode.modes()).unwrap_or_default(),
            "log-level":self.control.as_ref().map_or("info", |control| control.level),
            "ipv6":false, "tun":null,
        })
    }

    async fn set_mode(&self, mode: &str) -> Result<(), Error> {
        if let Some(current) = self.outbounds.mode() {
            current.set(mode, &self.outbounds).await;
        }
        Ok(())
    }

    fn proxies(&self) -> Map<String, Value> {
        self.outbounds.proxies()
    }

    fn proxy(&self, tag: &str) -> Option<Value> {
        self.outbounds.proxy(tag)
    }

    fn groups(&self) -> Vec<Value> {
        self.outbounds.groups()
    }

    async fn select(&self, group: &str, member: &str) -> Result<(), Error> {
        self.outbounds.select_member(group, member).await
    }

    async fn delay(
        &self,
        tag: &str,
        group: bool,
        url: Option<&str>,
        timeout: Duration,
    ) -> Result<BTreeMap<String, u16>, Error> {
        self.outbounds.delay(tag, group, url, timeout).await
    }

    fn rules(&self) -> Value {
        let rules = self.router.rules();
        json!({"rules": (!rules.is_empty()).then_some(rules)})
    }

    fn connections(&self) -> Value {
        self.control.as_ref().map_or_else(
            || json!({"connections":[],"uploadTotal":0,"downloadTotal":0}),
            |control| control.connections.snapshot(),
        )
    }

    fn totals(&self) -> (u64, u64) {
        self.control
            .as_ref()
            .map_or((0, 0), |control| control.connections.totals())
    }

    fn close(&self, id: Option<&str>) {
        if let Some(control) = &self.control {
            control.connections.close(id);
            if id.is_none() {
                self.outbounds.reset_connections();
            }
        }
    }

    fn logs(&self) -> Option<broadcast::Receiver<Log>> {
        self.control
            .as_ref()?
            .logs
            .read()
            .unwrap()
            .as_ref()
            .map(broadcast::Sender::subscribe)
    }

    async fn dns_query(&self, name: &str, kind: &str) -> Result<Value, Error> {
        let kind: RecordType = kind
            .parse()
            .map_err(|_| Error::invalid("invalid query type"))?;
        let query = cheese_dns::named_query(name, kind)?;
        let response = tokio::time::timeout(
            Duration::from_secs(10),
            self.outbounds.diagnostic_dns(&query),
        )
        .await
        .map_err(|_| Error::timeout())??;
        Ok(dns_view(&response))
    }

    async fn flush(&self, fake_ip: bool) -> Result<(), Error> {
        if fake_ip {
            self.outbounds.clear_fake_ip().await?;
        } else {
            self.outbounds.clear_dns_cache().await;
        }
        Ok(())
    }

    async fn download(&self, url: &str, detour: Option<&str>, file: &Path) -> io::Result<()> {
        let index = detour
            .map(|tag| {
                self.outbounds
                    .index(Some(tag))
                    .ok_or_else(|| super::invalid(format!("detour outbound not found: {tag}")))
            })
            .transpose()?
            .unwrap_or_else(|| self.outbounds.default_index());
        let file = tokio::fs::File::create(file).await?;
        fetch::download(
            self.outbounds.clone(),
            index,
            url,
            &mut LimitedWriter::new(file),
        )
        .await
    }
}

fn dns_view(response: &Message) -> Value {
    let flags = &response.metadata;
    let questions = response
        .queries
        .iter()
        .map(|query| {
            json!({
                "Name":query.name().to_ascii(),
                "Qtype":u16::from(query.query_type()), "Qclass":u16::from(query.query_class()),
            })
        })
        .collect::<Vec<_>>();
    let mut data = json!({
        "Status":u16::from(flags.response_code), "Question":questions, "Server":"internal",
        "TC":flags.truncation, "RD":flags.recursion_desired, "RA":flags.recursion_available,
        "AD":flags.authentic_data, "CD":flags.checking_disabled,
    });
    for (field, records) in [
        ("Answer", &response.answers),
        ("Authority", &response.authorities),
        ("Additional", &response.additionals),
    ] {
        if !records.is_empty() {
            data[field] = json!(records.iter().map(record_view).collect::<Vec<_>>());
        }
    }
    data
}

fn record_view(record: &Record) -> Value {
    json!({
        "name": record.name.to_ascii(), "type":u16::from(record.record_type()),
        "TTL":record.ttl, "data":record.data.to_string(),
    })
}

struct LimitedWriter {
    file: tokio::fs::File,
    remaining: usize,
}

impl LimitedWriter {
    fn new(file: tokio::fs::File) -> Self {
        Self {
            file,
            remaining: 64 * 1024 * 1024,
        }
    }
}

impl tokio::io::AsyncWrite for LimitedWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if bytes.len() > self.remaining {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dashboard archive exceeds download limit",
            )));
        }
        let count = std::task::ready!(std::pin::Pin::new(&mut self.file).poll_write(cx, bytes))?;
        self.remaining -= count;
        std::task::Poll::Ready(Ok(count))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.file).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.file).poll_shutdown(cx)
    }
}
